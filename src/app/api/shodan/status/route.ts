import { NextResponse } from 'next/server';
import { getClientIp, isRateLimited } from '@/lib/ssrf-guard';
import { budgetUsedToday, dailyBudget, isSameSiteRequest, shodanAccount, shodanConfigured } from '@/lib/shodan';

export const dynamic = 'force-dynamic';

/**
 * OSIRIS — whether the Shodan layer is set up, and what is left to spend.
 * Free for the account (it is not a search). The key is never in the response.
 */
const json = (body: unknown, status = 200) => NextResponse.json(body, { status, headers: { 'Cache-Control': 'no-store' } });

export async function GET(req: Request) {
  if (!isSameSiteRequest(req)) return json({ error: 'cross_site' }, 403);
  if (isRateLimited(getClientIp(req), 60, 60_000)) return json({ error: 'rate_limited' }, 429);
  const base = { configured: shodanConfigured(), usedToday: budgetUsedToday(), budget: dailyBudget() };
  if (!base.configured) return json({ ...base, plan: null, queryCredits: null });
  try {
    return json({ ...base, ...(await shodanAccount()) });
  } catch {
    return json({ ...base, plan: null, queryCredits: null });
  }
}
