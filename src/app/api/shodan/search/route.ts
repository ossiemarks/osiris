import { NextResponse } from 'next/server';
import { getClientIp, isRateLimited } from '@/lib/ssrf-guard';
import { SHODAN_QUERY, ShodanError, clampRadiusKm, isSameSiteRequest, searchShodan } from '@/lib/shodan';

export const dynamic = 'force-dynamic';

/**
 * OSIRIS — Shodan hosts around a point, for the Shodan map layer.
 * GET /api/shodan/search?lat=&lon=&radius_km=&query=
 *
 * Needs SHODAN_API_KEY, which stays on the server. Each uncached area spends one
 * Shodan query credit, so this is same-site only, rate limited, cached for six
 * hours and capped by SHODAN_DAILY_QUERY_BUDGET (default 10 a day).
 */
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  NextResponse.json(body, { status, headers: { 'Cache-Control': 'no-store', ...headers } });

export async function GET(req: Request) {
  if (!isSameSiteRequest(req)) return json({ error: 'cross_site' }, 403);
  if (isRateLimited(getClientIp(req), 30, 60_000)) return json({ error: 'rate_limited' }, 429);

  const params = new URL(req.url).searchParams;
  const lat = Number(params.get('lat'));
  const lon = Number(params.get('lon'));
  if (params.get('lat') === null || params.get('lon') === null || !Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) {
    return json({ error: 'invalid_point' }, 400);
  }
  const query = String(params.get('query') || '').trim();
  if (!SHODAN_QUERY.test(query) || /\bgeo:/i.test(query)) return json({ error: 'invalid_query' }, 400);

  try {
    const { snapshot, stale } = await searchShodan({ lat, lon, radiusKm: clampRadiusKm(params.get('radius_km')), query });
    return json(stale ? { ...snapshot, stale: true } : snapshot, 200, stale ? { 'X-Data-Stale': 'true' } : {});
  } catch (error) {
    if (error instanceof ShodanError) {
      return json({ error: error.code }, error.httpStatus, error.httpStatus === 429 ? { 'Retry-After': '3600' } : {});
    }
    return json({ error: 'shodan_unavailable' }, 502);
  }
}
