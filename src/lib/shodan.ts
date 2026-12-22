/* eslint-disable @typescript-eslint/no-explicit-any -- Shodan payloads are untyped JSON */
/**
 * OSIRIS — Shodan host search for the map layer (server side; the key never
 * reaches the browser).
 *
 * A filtered search such as the geo: filter used here spends one Shodan query
 * credit, and a dev plan has 100 a month. So results are cached six hours per
 * area, a daily budget refuses upstream calls past a soft cap, and the layer
 * only searches when it is switched on. The account status call is free.
 *
 * Shodan places a host by its IP, which is often a city centroid, so many hosts
 * share one coordinate. Rows keep the reported position; displayPosition()
 * spreads stacked points for drawing only, and every card says the place is
 * approximate.
 */
import fs from 'node:fs';
import path from 'node:path';

const SEARCH_URL = 'https://api.shodan.io/shodan/host/search';
const INFO_URL = 'https://api.shodan.io/api-info';
const SEARCH_TTL_MS = 6 * 3600_000;
const STATUS_TTL_MS = 15 * 60_000;
const DEFAULT_DAILY_BUDGET = 10;
const MAX_CACHED_AREAS = 200;

/** Search radius the proxy accepts, in kilometres. */
export const SHODAN_RADIUS_KM = Object.freeze({ min: 1, max: 50, default: 10 });
/** A free-text filter: Shodan filter syntax, with any double quotes in pairs. */
export const SHODAN_QUERY = /^(?=(?:[^"]*"[^"]*")*[^"]*$)[A-Za-z0-9 _.:/*,"@-]{0,120}$/;

export interface ShodanHost {
  stableId: string;
  ip: string;
  port: number;
  transport: string | null;
  product: string | null;
  version: string | null;
  os: string | null;
  org: string | null;
  isp: string | null;
  asn: string | null;
  hostnames: string[];
  domains: string[];
  tags: string[];
  title: string | null;
  city: string | null;
  country: string | null;
  countryCode: string | null;
  lat: number;
  lon: number;
  seen: number | null;
  vulnCount: number;
  vulns: string[];
}

export interface ShodanSnapshot {
  fetchedAt: number;
  total: number | null;
  rows: ShodanHost[];
}

const textOrNull = (value: unknown): string | null => (typeof value === 'string' && value.trim() ? value.trim() : null);
const finiteOrNull = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null);
const stringList = (value: unknown, max: number): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string' && !!item).slice(0, max) : [];

/** The rows of a `/shodan/host/search` response, or null when it is not a result set. */
export function normalizeShodanMatches(payload: any): ShodanHost[] | null {
  if (!Array.isArray(payload?.matches)) return null;
  const rows: ShodanHost[] = [];
  const seen = new Set<string>();
  for (const match of payload.matches) {
    if (!match || typeof match !== 'object') continue;
    const ip = textOrNull(match.ip_str);
    const port = Number(match.port);
    if (!ip || !Number.isInteger(port) || port < 0 || port > 65535) continue;
    const lat = finiteOrNull(match.location?.latitude);
    const lon = finiteOrNull(match.location?.longitude);
    if (lat === null || lon === null || Math.abs(lat) > 90 || Math.abs(lon) > 180) continue;
    const stableId = `${ip}:${port}`;
    if (seen.has(stableId)) continue;
    seen.add(stableId);
    const vulns = match.vulns && typeof match.vulns === 'object' && !Array.isArray(match.vulns)
      ? Object.keys(match.vulns).filter(id => /^CVE-\d{4}-\d{4,}$/i.test(id))
      : [];
    const stamp = String(match.timestamp || '');
    const seenMs = Date.parse(stamp.endsWith('Z') ? stamp : `${stamp}Z`);
    rows.push({
      stableId, ip, port,
      transport: textOrNull(match.transport),
      product: textOrNull(match.product),
      version: textOrNull(match.version),
      os: textOrNull(match.os),
      org: textOrNull(match.org),
      isp: textOrNull(match.isp),
      asn: textOrNull(match.asn),
      hostnames: stringList(match.hostnames, 4),
      domains: stringList(match.domains, 4),
      tags: stringList(match.tags, 6),
      title: textOrNull(match.http?.title),
      city: textOrNull(match.location?.city),
      country: textOrNull(match.location?.country_name),
      countryCode: textOrNull(match.location?.country_code),
      lat, lon,
      seen: Number.isFinite(seenMs) ? seenMs : null,
      vulnCount: vulns.length,
      vulns: vulns.slice(0, 5),
    });
  }
  // Hosts with known CVEs first, then the most recently seen.
  rows.sort((a, b) => b.vulnCount - a.vulnCount || (b.seen ?? 0) - (a.seen ?? 0));
  return rows;
}

/** A radius clamped into the accepted band; anything that is not a number takes the default. */
export function clampRadiusKm(value: unknown): number {
  const number = Number(value);
  if (value === null || value === '' || !Number.isFinite(number)) return SHODAN_RADIUS_KM.default;
  return Math.min(SHODAN_RADIUS_KM.max, Math.max(SHODAN_RADIUS_KM.min, number));
}

/**
 * Where to draw a host: a stable offset of at most about 150 m, so hosts that
 * share a centroid fan out instead of stacking. The record keeps its own place.
 */
export function displayPosition(row: Pick<ShodanHost, 'stableId' | 'lat' | 'lon'>): { lat: number; lon: number } {
  let hash = 2166136261;
  for (const char of row.stableId) {
    hash ^= char.charCodeAt(0);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  const angle = ((hash % 360) * Math.PI) / 180;
  const radiusM = 40 + ((hash >>> 9) % 110);
  const dLat = (radiusM * Math.cos(angle)) / 111_320;
  const dLon = (radiusM * Math.sin(angle)) / (111_320 * Math.max(0.2, Math.cos((row.lat * Math.PI) / 180)));
  return { lat: row.lat + dLat, lon: row.lon + dLon };
}

/* ── the daily budget ─────────────────────────────────────────────────── */

interface Budget { date: string; count: number }
const budgetFile = () => process.env.SHODAN_BUDGET_FILE || path.join(process.cwd(), '.cache', 'shodan-budget.json');
const utcDay = (now: number) => new Date(now).toISOString().slice(0, 10);

/** A stored counter, or a fresh one when it is missing, malformed or from another UTC day. */
export function normalizeBudget(stored: unknown, today: string): Budget {
  const s = stored as Partial<Budget> | null;
  return s && s.date === today && Number.isInteger(s.count) && (s.count as number) >= 0
    ? { date: today, count: s.count as number }
    : { date: today, count: 0 };
}

export function dailyBudget(env: Record<string, string | undefined> = process.env): number {
  const raw = Number.parseInt(env.SHODAN_DAILY_QUERY_BUDGET || '', 10);
  return Number.isInteger(raw) && raw >= 0 ? raw : DEFAULT_DAILY_BUDGET;
}

// Module state would reset on every hot reload in development, and with it the
// spend count, so it lives on globalThis and is mirrored to a file.
const g = globalThis as unknown as {
  __shodanBudget?: Budget;
  __shodanSearches?: Map<string, { value: ShodanSnapshot; savedAt: number }>;
  __shodanInflight?: Map<string, Promise<ShodanSnapshot>>;
  __shodanStatus?: { value: ShodanAccount; savedAt: number };
};

function currentBudget(now: number): Budget {
  if (!g.__shodanBudget) {
    let stored: unknown = null;
    try { stored = JSON.parse(fs.readFileSync(budgetFile(), 'utf8')); } catch { /* none yet */ }
    g.__shodanBudget = normalizeBudget(stored, utcDay(now));
  }
  g.__shodanBudget = normalizeBudget(g.__shodanBudget, utcDay(now));
  return g.__shodanBudget;
}

/** Take one credit if the daily cap allows it. Check and increment are one synchronous step. */
export function reserveCredit(now = Date.now(), cap = dailyBudget()): boolean {
  const budget = currentBudget(now);
  if (budget.count >= cap) return false;
  g.__shodanBudget = { date: budget.date, count: budget.count + 1 };
  try {
    fs.mkdirSync(path.dirname(budgetFile()), { recursive: true });
    fs.writeFileSync(budgetFile(), JSON.stringify(g.__shodanBudget));
  } catch { /* the in-memory count still governs this process */ }
  return true;
}

export function budgetUsedToday(now = Date.now()): number {
  return currentBudget(now).count;
}

/** For tests: forget the counter and every cache. */
export function resetShodanState(): void {
  g.__shodanBudget = undefined;
  g.__shodanSearches = undefined;
  g.__shodanInflight = undefined;
  g.__shodanStatus = undefined;
}

/* ── upstream ─────────────────────────────────────────────────────────── */

export class ShodanError extends Error {
  constructor(public code: 'shodan_unconfigured' | 'budget_exhausted' | 'shodan_unavailable', public httpStatus: number) {
    super(code);
  }
}

const apiKey = () => String(process.env.SHODAN_API_KEY || '').trim();
export const shodanConfigured = () => Boolean(apiKey());

async function upstreamJson(url: string, timeoutMs: number): Promise<any> {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs), redirect: 'error', headers: { Accept: 'application/json' }, cache: 'no-store' });
  if (res.status === 401) throw new ShodanError('shodan_unconfigured', 503);
  if (!res.ok) throw new ShodanError('shodan_unavailable', 502);
  return res.json();
}

export interface ShodanAccount { plan: string | null; queryCredits: number | null; monthlyQueryCredits: number | null }

/** The plan and remaining credits. Free: it is not a search. Cached for fifteen minutes. */
export async function shodanAccount(now = Date.now()): Promise<ShodanAccount> {
  const cached = g.__shodanStatus;
  if (cached && now - cached.savedAt < STATUS_TTL_MS) return cached.value;
  const url = new URL(INFO_URL);
  url.searchParams.set('key', apiKey());
  const info = await upstreamJson(url.href, 15_000);
  const value: ShodanAccount = {
    plan: typeof info?.plan === 'string' ? info.plan : null,
    queryCredits: Number.isFinite(info?.query_credits) ? info.query_credits : null,
    monthlyQueryCredits: Number.isFinite(info?.usage_limits?.query_credits) ? info.usage_limits.query_credits : null,
  };
  g.__shodanStatus = { value, savedAt: now };
  return value;
}

export interface ShodanArea { lat: number; lon: number; radiusKm: number; query: string }

/**
 * Hosts around a point. Cached six hours per 0.01° cell; concurrent callers for
 * one cell share a single upstream call; on an upstream failure the last good
 * answer is served, marked stale.
 */
export async function searchShodan(area: ShodanArea, now = Date.now()): Promise<{ snapshot: ShodanSnapshot; stale: boolean }> {
  if (!apiKey()) throw new ShodanError('shodan_unconfigured', 503);
  const searches = (g.__shodanSearches ??= new Map());
  const inflight = (g.__shodanInflight ??= new Map());
  const key = `${area.lat.toFixed(2)},${area.lon.toFixed(2)},${Math.round(area.radiusKm)},${area.query}`;
  const previous = searches.get(key);
  if (previous && now - previous.savedAt < SEARCH_TTL_MS) return { snapshot: previous.value, stale: false };

  let pending = inflight.get(key);
  if (!pending) {
    pending = (async () => {
      const url = new URL(SEARCH_URL);
      url.searchParams.set('key', apiKey());
      url.searchParams.set('query', `geo:${area.lat.toFixed(4)},${area.lon.toFixed(4)},${Math.round(area.radiusKm)}${area.query ? ` ${area.query}` : ''}`);
      if (!reserveCredit(now)) throw new ShodanError('budget_exhausted', 429);
      const payload = await upstreamJson(url.href, 45_000);
      const rows = normalizeShodanMatches(payload);
      if (rows === null) throw new ShodanError('shodan_unavailable', 502);
      const snapshot: ShodanSnapshot = { fetchedAt: now, total: Number.isFinite(payload.total) ? payload.total : null, rows };
      searches.delete(key);
      searches.set(key, { value: snapshot, savedAt: now });
      if (searches.size > MAX_CACHED_AREAS) searches.delete(searches.keys().next().value as string);
      return snapshot;
    })().finally(() => inflight.delete(key));
    inflight.set(key, pending);
  }
  try {
    return { snapshot: await pending, stale: false };
  } catch (error) {
    if (previous) return { snapshot: previous.value, stale: true };
    throw error;
  }
}

/**
 * Whether a request came from this site's own pages. The search spends the
 * operator's credits, so a request that cannot show where it came from is
 * refused. A browser's Sec-Fetch-Site decides when present; it is only sent in
 * secure contexts, so otherwise the Origin or Referer host must match. A client
 * outside a browser can forge these: the daily budget is what bounds that.
 */
export function isSameSiteRequest(req: Request): boolean {
  const site = req.headers.get('sec-fetch-site');
  if (site) return site === 'same-origin';
  const source = req.headers.get('origin') || req.headers.get('referer');
  if (!source) return false;
  try {
    return new URL(source).host === (req.headers.get('x-forwarded-host') || req.headers.get('host'));
  } catch {
    return false;
  }
}
