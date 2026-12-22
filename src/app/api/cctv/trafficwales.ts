/* eslint-disable @typescript-eslint/no-explicit-any -- DATEX II payloads are untyped JSON */
import https from 'node:https';
import os from 'node:os';
import tls from 'node:tls';
import { spawn } from 'node:child_process';
import { Duplex } from 'node:stream';
import { cachedSource } from '@/lib/sourceCache';
import type { CctvCamera } from './types';

/**
 * OSIRIS — Traffic Wales trunk-road cameras for South Wales (M4, A470, A465, …),
 * from the Traffic Wales Data Services DATEX II v3.0 API.
 *
 * Upstream: POST /User/Auth/Authenticate → plain-text JWT (about 30 minutes),
 * then GET /DatexII/TrafficWales/3.0/Cctv/Locations (positions and still-image
 * URLs) and GET /DatexII/TrafficWales/3.0/Cctv (per-camera `inhibit` status).
 *
 * The API only answers allow-listed source addresses. When
 * TRAFFIC_WALES_RELAY_SSH names an allow-listed host (`user@host`), every API
 * connection is carried over `ssh -W` through that host, so the request leaves
 * from its address while TLS still ends here against the real API certificate:
 * the relay never sees the credentials or the token. Unset, the server connects
 * directly (for a host that is itself allow-listed).
 *
 * The stills are public and load straight from traffic.wales in the browser.
 * The credentials (TRAFFIC_WALES_USERNAME, TRAFFIC_WALES_PASSWORD) stay on the
 * server; without them the source is off and loads nothing.
 */

const DEFAULT_API_URL = 'https://Test-Api.Data-Services.Traffic.Wales';
/** Cameras at or south of this latitude are South Wales. The catalog holds none
 *  between about 51.9°N (A40/A465) and 52.4°N (A44), so this splits the M4 and
 *  Heads of the Valleys network from mid and north Wales. */
export const DEFAULT_SOUTH_WALES_MAX_LAT = 52.0;
const REQUEST_TIMEOUT_MS = 15_000;
const RESPONSE_CAP_BYTES = 4 * 1024 * 1024;
const REFRESH_MS = 15 * 60 * 1000;
/** Renew the token this long before its `exp`. */
const TOKEN_REFRESH_MARGIN_MS = 60_000;
/** The validating server's clock trails the issuing one, so a fresh token is
 *  briefly refused as "not valid before"; wait and ask again. */
const NOT_YET_VALID_RETRY_MS = 2_000;
const NOT_YET_VALID_RETRIES = 3;

export interface TrafficWalesConfig {
  username: string;
  password: string;
  apiUrl: string;
  relaySsh: string;
  relaySshKey: string;
  maxLat: number;
}

/** One South Wales camera, as read from the two DATEX II publications. */
export interface TrafficWalesCamera {
  id: string;
  name: string;
  road: string;
  lat: number;
  lon: number;
  direction: string;
  imageUrl: string;
}

let token: { value: string; expiresAt: number } | null = null;
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

type Env = Record<string, string | undefined>;

export function trafficWalesConfig(env: Env = process.env): TrafficWalesConfig {
  const maxLat = Number.parseFloat(env.CCTV_WALES_MAX_LAT || '');
  return {
    username: String(env.TRAFFIC_WALES_USERNAME || '').trim(),
    password: String(env.TRAFFIC_WALES_PASSWORD || ''),
    apiUrl: String(env.TRAFFIC_WALES_API_URL || DEFAULT_API_URL).trim(),
    relaySsh: String(env.TRAFFIC_WALES_RELAY_SSH || '').trim(),
    relaySshKey: String(env.TRAFFIC_WALES_RELAY_SSH_KEY || '').trim(),
    maxLat: Number.isFinite(maxLat) ? maxLat : DEFAULT_SOUTH_WALES_MAX_LAT,
  };
}

export function isTrafficWalesConfigured(env: Env = process.env): boolean {
  const cfg = trafficWalesConfig(env);
  return Boolean(cfg.username && cfg.password);
}

/** The `ssh -W` arguments that carry one connection through the relay host. */
export function relaySshArgs(
  { relaySsh, relaySshKey }: Pick<TrafficWalesConfig, 'relaySsh' | 'relaySshKey'>,
  host: string,
  port: number,
): string[] {
  // The destination is a bare argument; it must never read as an option.
  if (!/^[A-Za-z0-9_][A-Za-z0-9_.@:-]*$/.test(relaySsh)) {
    throw new Error('TRAFFIC_WALES_RELAY_SSH must be user@host');
  }
  const args = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=accept-new'];
  if (relaySshKey) {
    const key = relaySshKey.startsWith('~/') ? `${os.homedir()}${relaySshKey.slice(1)}` : relaySshKey;
    args.push('-i', key, '-o', 'IdentitiesOnly=yes');
  }
  args.push('-W', `${host}:${port}`, relaySsh);
  return args;
}

/** A TLS connection to host:port, through the SSH relay when one is set. */
function openTlsSocket(cfg: TrafficWalesConfig, host: string, port: number): tls.TLSSocket {
  if (!cfg.relaySsh) return tls.connect({ host, port, servername: host });
  const child = spawn('ssh', relaySshArgs(cfg, host, port), { stdio: ['pipe', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', chunk => { if (stderr.length < 2000) stderr += chunk; });
  const carrier = Duplex.from({ writable: child.stdin, readable: child.stdout });
  const socket = tls.connect({ socket: carrier, servername: host });
  // ssh closing its pipes after a finished response shows up as a late
  // "Premature close"; with no request left listening it must not go unhandled.
  socket.on('error', () => {});
  child.on('error', err => socket.destroy(err));
  child.on('exit', code => {
    if (code) socket.destroy(new Error(`ssh relay exited ${code}: ${stderr.trim().split('\n').pop() || 'no output'}`));
  });
  socket.on('close', () => child.kill());
  return socket;
}

interface ApiResponse { status: number; headers: Record<string, string | string[] | undefined>; text: string }

/** One HTTPS request to the API, through the relay when configured. */
function apiRequest(
  cfg: TrafficWalesConfig,
  { method = 'GET', path, headers = {}, body }: { method?: string; path: string; headers?: Record<string, string>; body?: string },
): Promise<ApiResponse> {
  const base = new URL(cfg.apiUrl);
  if (base.protocol !== 'https:') return Promise.reject(new Error('TRAFFIC_WALES_API_URL must be https'));
  const host = base.hostname;
  const port = Number(base.port) || 443;
  // A per-request createConnection is ignored once an agent is in play, so the
  // relay socket factory lives on the agent.
  const agent = new https.Agent({ keepAlive: false, maxSockets: 1 });
  (agent as unknown as { createConnection: () => tls.TLSSocket }).createConnection = () => openTlsSocket(cfg, host, port);
  return new Promise((resolve, reject) => {
    const req = https.request({ host, port, method, path, headers: { Host: base.host, ...headers }, agent, timeout: REQUEST_TIMEOUT_MS }, res => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > RESPONSE_CAP_BYTES) { req.destroy(new Error('response exceeds size cap')); return; }
        chunks.push(chunk);
      });
      res.on('end', () => resolve({ status: res.statusCode || 0, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('request timed out')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

/** The expiry (epoch ms) from a JWT's `exp`, else a cautious ten minutes. */
export function tokenExpiryMs(jwt: string, now = Date.now()): number {
  try {
    const claims = JSON.parse(Buffer.from(String(jwt).split('.')[1], 'base64url').toString('utf8'));
    if (Number.isFinite(claims.exp)) return claims.exp * 1000;
  } catch { /* an opaque token: fall through */ }
  return now + 10 * 60 * 1000;
}

async function getToken(cfg: TrafficWalesConfig): Promise<string> {
  if (token && Date.now() < token.expiresAt - TOKEN_REFRESH_MARGIN_MS) return token.value;
  const res = await apiRequest(cfg, {
    method: 'POST',
    path: '/User/Auth/Authenticate',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: cfg.username, password: cfg.password }),
  });
  // The token arrives as bare text, or JSON-quoted when JSON is negotiated.
  const value = res.text.trim().replace(/^"|"$/g, '');
  if (res.status !== 200 || value.split('.').length !== 3) throw new Error(`Traffic Wales authenticate HTTP ${res.status}`);
  token = { value, expiresAt: tokenExpiryMs(value) };
  return value;
}

async function apiGetJson(cfg: TrafficWalesConfig, path: string): Promise<any> {
  for (let attempt = 0; ; attempt++) {
    const bearer = await getToken(cfg);
    const res = await apiRequest(cfg, { path, headers: { Authorization: `Bearer ${bearer}` } });
    if (res.status === 200) return JSON.parse(res.text);
    if (res.status !== 401 || attempt >= NOT_YET_VALID_RETRIES) throw new Error(`Traffic Wales ${path} HTTP ${res.status}`);
    const notYetValid = /not valid before/i.test(String(res.headers['www-authenticate'] || ''));
    if (!notYetValid) token = null; // refused outright: sign in again
    await sleep(NOT_YET_VALID_RETRY_MS);
  }
}

/** The English value of a DATEX II multilingual string, else the first. */
function englishValue(values: unknown): string {
  const list = Array.isArray(values) ? values : [];
  const en = list.find(v => v?.lang === 'en' || v?.['@lang'] === 'en') || list[0];
  return String(en?.Value ?? en?.['#text'] ?? '').trim();
}

/** Whether a still-image URL is https on the official traffic.wales domain. */
export function isTrafficWalesImageUrl(value: unknown): boolean {
  try {
    const url = new URL(String(value || ''));
    return url.protocol === 'https:' && (url.hostname === 'traffic.wales' || url.hostname.endsWith('.traffic.wales'));
  } catch {
    return false;
  }
}

/**
 * Join the DATEX II location and status publications into camera records.
 * Drops cameras the operator has inhibited, cameras without finite coordinates
 * or an official-domain still URL, and cameras north of `maxLat`.
 */
export function parseTrafficWalesCameras(locations: any, status: any, { maxLat = DEFAULT_SOUTH_WALES_MAX_LAT } = {}): TrafficWalesCamera[] {
  const inhibited = new Set<string>();
  for (const situation of status?.situation || []) {
    for (const record of situation?.situationRecord || []) {
      const ref = record?.locationReference?.predefinedLocationReference?.id;
      const extensions: any[] = record?._situationRecordExtension?.Any || [];
      const inhibit = extensions.some(ext => String(ext?.inhibit?.['#text'] ?? ext?.inhibit).toLowerCase() === 'true');
      if (ref && inhibit) inhibited.add(ref);
    }
  }

  const cameras: TrafficWalesCamera[] = [];
  for (const ref of locations?.predefinedLocationReference || []) {
    const refId = String(ref?.id || '').trim();
    if (!refId || inhibited.has(refId)) continue;
    const point = ref?.location?.tpegPointLocation;
    const lat = Number(point?.point?.pointCoordinates?.latitude);
    const lon = Number(point?.point?.pointCoordinates?.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat > maxLat) continue;
    const extension = ((ref?._predefinedLocationExtension?.Any || []) as any[])
      .map(ext => ext?.CCTVPredefinedLocationExtension)
      .find(Boolean);
    const imageUrl = String(extension?.cctvUri || '');
    if (!isTrafficWalesImageUrl(imageUrl)) continue;
    cameras.push({
      id: `wales-${refId.replace(/^CCTVCAM_/i, '').toLowerCase()}`,
      name: englishValue(ref?.predefinedLocationName?.values) || refId,
      road: String(extension?.road || '').trim(),
      lat,
      lon,
      direction: String(point?.tpegDirection?.Value || ''),
      imageUrl,
    });
  }
  return cameras;
}

/** Map one record to the map's camera shape. Exported for tests. */
export function mapTrafficWalesCamera(camera: TrafficWalesCamera): CctvCamera {
  return {
    id: camera.id,
    lat: Math.round(camera.lat * 1e6) / 1e6,
    lng: Math.round(camera.lon * 1e6) / 1e6,
    name: camera.name,
    city: camera.road ? `${camera.road}, South Wales` : 'South Wales',
    country: 'United Kingdom',
    feed_url: camera.imageUrl,
    source: 'Traffic Wales',
  };
}

let lastGood: CctvCamera[] = [];

/**
 * The South Wales cameras. Resolves [] when no credentials are set. On an
 * upstream or relay failure it serves the last good list rather than dropping
 * the cameras for a whole refresh.
 */
export const fetchTrafficWalesCameras = cachedSource('south-wales', async (): Promise<CctvCamera[]> => {
  const cfg = trafficWalesConfig();
  if (!cfg.username || !cfg.password) return [];
  try {
    // One after the other: the first call signs in and absorbs the token's
    // not-yet-valid window, so the second reuses a token known to work.
    const locations = await apiGetJson(cfg, '/DatexII/TrafficWales/3.0/Cctv/Locations?format=Json');
    const status = await apiGetJson(cfg, '/DatexII/TrafficWales/3.0/Cctv?format=Json');
    const cameras = parseTrafficWalesCameras(locations, status, { maxLat: cfg.maxLat }).map(mapTrafficWalesCamera);
    console.log(`[OSIRIS] Traffic Wales cameras: ${cameras.length} live at or south of ${cfg.maxLat}°N${cfg.relaySsh ? ` (via relay ${cfg.relaySsh.replace(/^.*@/, '')})` : ''}`);
    lastGood = cameras;
    return cameras;
  } catch (error) {
    console.warn(`[OSIRIS] Traffic Wales download failed (serving ${lastGood.length} cached):`, (error as Error)?.message || error);
    return lastGood;
  }
}, REFRESH_MS);
