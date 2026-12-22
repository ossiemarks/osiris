/* eslint-disable @typescript-eslint/no-explicit-any -- rows are read loosely in tests */
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  SHODAN_QUERY,
  ShodanError,
  clampRadiusKm,
  isSameSiteRequest,
  normalizeBudget,
  normalizeShodanMatches,
  resetShodanState,
  searchShodan,
} from './shodan';
import { displayPosition } from './shodan-display';

const match = (over: Record<string, unknown> = {}) => ({
  ip_str: '203.0.113.7', port: 443, transport: 'tcp', product: 'nginx', timestamp: '2026-12-01T10:00:00.000000',
  location: { latitude: 51.5, longitude: -0.12, city: 'London', country_name: 'United Kingdom', country_code: 'GB' },
  vulns: { 'CVE-2024-0001': {}, junk: {} }, ...over,
});

describe('normalizeShodanMatches', () => {
  it('returns null for a payload that is not a result set', () => {
    expect(normalizeShodanMatches({})).toBeNull();
    expect(normalizeShodanMatches(null)).toBeNull();
  });

  it('keeps valid hosts, drops bad ones and duplicates, and puts CVE hosts first', () => {
    const rows = normalizeShodanMatches({ matches: [
      match({ ip_str: '203.0.113.1', vulns: undefined }),
      match(),
      match(),
      match({ ip_str: '203.0.113.2', port: 70000 }),
      match({ ip_str: '203.0.113.3', location: { latitude: 91, longitude: 0 } }),
      null,
    ] }) as any[];
    expect(rows.map(r => r.stableId)).toEqual(['203.0.113.7:443', '203.0.113.1:443']);
    expect(rows[0]).toMatchObject({ vulnCount: 1, vulns: ['CVE-2024-0001'], city: 'London' });
    expect(rows[0].seen).toBe(Date.parse('2026-12-01T10:00:00Z'));
  });
});

describe('search limits', () => {
  it('clamps the radius and defaults a missing or bad one', () => {
    expect(clampRadiusKm('500')).toBe(50);
    expect(clampRadiusKm('0')).toBe(1);
    expect(clampRadiusKm(null)).toBe(10);
    expect(clampRadiusKm('abc')).toBe(10);
  });

  it('accepts filter text but not a quote-breaking one', () => {
    expect(SHODAN_QUERY.test('port:443 product:nginx')).toBe(true);
    expect(SHODAN_QUERY.test('a;b')).toBe(false);
    expect(SHODAN_QUERY.test('org:"Example Ltd" port:22')).toBe(true);
    expect(SHODAN_QUERY.test('org:"Example')).toBe(false);
    expect(SHODAN_QUERY.test('"')).toBe(false);
  });

  it('spreads hosts that share a point by under 200 m, the same way each time', () => {
    const row = { stableId: '203.0.113.7:443', lat: 51.5, lon: -0.12 };
    const a = displayPosition(row);
    expect(a).toEqual(displayPosition(row));
    expect(Math.hypot((a.lat - 51.5) * 111_320, (a.lon + 0.12) * 111_320 * Math.cos((51.5 * Math.PI) / 180))).toBeLessThan(200);
  });

  it('starts a new count on a new UTC day and for a damaged one', () => {
    expect(normalizeBudget({ date: '2026-12-01', count: 4 }, '2026-12-01')).toEqual({ date: '2026-12-01', count: 4 });
    expect(normalizeBudget({ date: '2026-11-30', count: 4 }, '2026-12-01')).toEqual({ date: '2026-12-01', count: 0 });
    expect(normalizeBudget({ date: '2026-12-01', count: -1 }, '2026-12-01')).toEqual({ date: '2026-12-01', count: 0 });
  });
});

describe('same-site gate', () => {
  const req = (headers: Record<string, string>) => new Request('http://localhost/api/shodan/search', { headers });
  it('refuses cross-site pages and accepts the site itself', () => {
    expect(isSameSiteRequest(req({ 'sec-fetch-site': 'cross-site' }))).toBe(false);
    expect(isSameSiteRequest(req({ origin: 'https://evil.example', host: 'localhost:3000' }))).toBe(false);
    expect(isSameSiteRequest(req({ origin: 'http://localhost:3000', host: 'localhost:3000' }))).toBe(true);
    expect(isSameSiteRequest(req({ 'sec-fetch-site': 'same-origin' }))).toBe(true);
    expect(isSameSiteRequest(req({ referer: 'http://localhost:3000/', host: 'localhost:3000' }))).toBe(true);
  });

  it('refuses a request that cannot show where it came from', () => {
    expect(isSameSiteRequest(req({}))).toBe(false);
    expect(isSameSiteRequest(req({ host: 'localhost:3000' }))).toBe(false);
    expect(isSameSiteRequest(req({ 'sec-fetch-site': 'same-site' }))).toBe(false);
    expect(isSameSiteRequest(req({ 'sec-fetch-site': 'none' }))).toBe(false);
    expect(isSameSiteRequest(req({ referer: 'https://evil.example/', host: 'localhost:3000' }))).toBe(false);
    expect(isSameSiteRequest(req({ origin: 'null', host: 'localhost:3000' }))).toBe(false);
  });
});

describe('searchShodan', () => {
  const area = { lat: 51.5, lon: -0.12, radiusKm: 10, query: '' };
  beforeEach(() => { resetShodanState(); process.env.SHODAN_BUDGET_FILE = path.join(os.tmpdir(), `osiris-shodan-budget-${process.pid}.json`); process.env.SHODAN_API_KEY = 'test-key'; process.env.SHODAN_DAILY_QUERY_BUDGET = '1'; });
  afterEach(() => { vi.unstubAllGlobals(); fs.rmSync(process.env.SHODAN_BUDGET_FILE!, { force: true }); delete process.env.SHODAN_API_KEY; delete process.env.SHODAN_DAILY_QUERY_BUDGET; delete process.env.SHODAN_BUDGET_FILE; resetShodanState(); });

  it('puts the area filter ahead of the free text', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ matches: [], total: 0 })));
    vi.stubGlobal('fetch', fetchMock);
    await searchShodan({ ...area, query: 'port:22' });
    expect(new URL(fetchMock.mock.calls[0][0]).searchParams.get('query')).toBe('geo:51.5000,-0.1200,10 port:22');
  });

  it('is unconfigured without a key', async () => {
    delete process.env.SHODAN_API_KEY;
    await expect(searchShodan(area)).rejects.toMatchObject({ code: 'shodan_unconfigured' });
  });

  it('spends one credit, serves the repeat from cache, then refuses past the budget', async () => {
    const fetchMock = vi.fn(async () => Response.json({ total: 1, matches: [match()] }));
    vi.stubGlobal('fetch', fetchMock);
    const first = await searchShodan(area);
    expect(first.snapshot.rows).toHaveLength(1);
    await searchShodan(area);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String((fetchMock.mock.calls[0] as unknown[])[0])).toContain('geo%3A51.5000%2C-0.1200%2C10');
    await expect(searchShodan({ ...area, lat: 40 })).rejects.toBeInstanceOf(ShodanError);
    await expect(searchShodan({ ...area, lat: 40 })).rejects.toMatchObject({ code: 'budget_exhausted', httpStatus: 429 });
  });
});
