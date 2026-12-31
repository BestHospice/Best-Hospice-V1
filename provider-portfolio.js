'use strict';
const { reportWindow } = require('./provider-executive-report');
const { resolveProviderCmsContext } = require('./cms-provider-resolver');
const { MIN_COMPARABLE_PEERS, QUALITY_SOURCE } = require('./cms-hospice-quality');

// Same UTC cohort and outcome vocabulary as the individual monthly report.
// First collapse retries per office, then collapse offices per request. A
// pending office stays visible even when a sibling has recorded an outcome.
async function monthlyActivity(db, ids, range) {
  return db.$queryRaw`
    WITH sent AS (
      SELECT DISTINCT n."providerId", n."leadId"
      FROM "LeadNotification" n JOIN "Lead" l ON l.id=n."leadId"
      WHERE n."providerId" = ANY(${ids}::text[]) AND n.status='sent'
        AND l."createdAt" >= ${range.split.toISOString()}::timestamp
        AND l."createdAt" < ${range.until.toISOString()}::timestamp
    ), outcomes AS (
      SELECT s."providerId", s."leadId",
        CASE WHEN o.status='admitted' THEN 3
          WHEN o.status IN ('contacted','qualified') THEN 2
          WHEN o.status IN ('not_a_fit','no_response') THEN 1 ELSE 0 END AS stage
      FROM sent s LEFT JOIN "LeadOutcome" o USING ("providerId","leadId")
    ), grouped AS (
      SELECT "providerId", "leadId", max(stage) AS stage
      FROM outcomes GROUP BY GROUPING SETS (("providerId","leadId"),("leadId"))
    )
    SELECT "providerId", count(*)::int AS sent,
      count(*) FILTER (WHERE stage=3)::int AS admitted,
      count(*) FILTER (WHERE stage=2)::int AS contacted,
      count(*) FILTER (WHERE stage=0)::int AS pending
    FROM grouped GROUP BY "providerId"`;
}

function score(q, code) {
  const m = q.measures.find(m => m.measureCode === code);
  if (!m?.provider?.published || m.provider.suppressed || !Number.isFinite(m.provider.value)) return null;
  const result = { value: m.provider.value, period: m.period };
  if (m.period && m.comparisonAllowed && m.peers?.comparableCount >= MIN_COMPARABLE_PEERS &&
      Number.isFinite(m.peers.median) && m.direction === 'higher_better') {
    result.median = m.peers.median;
    result.count = m.peers.comparableCount;
    const checks = (m.overlapChecks || []).filter(c => c.minSharedZips > 1 &&
      c.comparableCount >= MIN_COMPARABLE_PEERS && Number.isFinite(c.median));
    result.stable = checks.length > 0 && checks.every(c =>
      Math.sign(result.value - c.median) === Math.sign(result.value - result.median));
  }
  return result;
}

async function buildPortfolio(db, accountId, { quality, funnel, now = new Date(), resolve = resolveProviderCmsContext }) {
  if (!accountId) return null;
  const links = await db.providerUserProvider.findMany({
    where: { providerUserId: accountId },
    select: { provider: { select: { id: true, name: true, city: true, state: true, address: true } } }
  });
  if (!links.length) return null;
  const locations = links.map(l => l.provider).sort((a,b) => a.name.localeCompare(b.name) || a.city.localeCompare(b.city));
  const range = reportWindow(now);
  const rows = funnel ? await monthlyActivity(db, locations.map(p => p.id), range) : [];
  function counts(id) {
    if (!funnel) return null;
    const { sent=0, admitted=0, contacted=0, pending=0 } = rows.find(r => r.providerId === id) || {};
    return { sent, admitted, contacted, pending };
  }
  if (quality && db.qualityTask) {
    // Omit employee contact data from the portfolio and its printout.
    try {
      const tasks = await db.qualityTask.findMany({
        where:{providerId:{in:locations.map(p=>p.id)},status:{not:'completed'}},
        select:{providerId:true,due:true,status:true,code:true,snapshot:true},orderBy:{due:'asc'}
      });
      const labels = new Map(require('./data/cms-hospice-quality-measures.json').measures.map(m=>[m.measureCode,m.shortLabel]));
      for (const office of locations) office.openTasks=tasks.filter(t=>t.providerId===office.id)
        .map(t=>({label:(labels.get(t.code)||'Quality review')+(t.snapshot?.title?' · '+(t.snapshot.taskKey==='custom'?'Custom task':t.snapshot.title):''),due:t.due,status:t.status}));
    } catch { /* Keep the office selector available during migration. */ }
  }
  const groups = new Map();
  for (const p of locations) {
    p.activity = counts(p.id);
    p.ccn = null;
    if (!quality) continue;
    const r = await resolve(db, p.id);
    if (r.status !== 'resolved' || r.facility?.source !== QUALITY_SOURCE || !r.facility.ccn) continue;
    p.ccn = r.facility.ccn;
    if (!groups.has(p.ccn)) groups.set(p.ccn, { ccn:p.ccn, ids:[], shared:false });
    const group = groups.get(p.ccn);
    group.ids.push(p.id);
    group.shared ||= Boolean(r.metricScope) || group.ids.length > 1;
  }
  const excludeCcns = new Set(groups.keys());
  for (const group of groups.values()) {
    // One report per certification. Never use an unlinked anchor as a login.
    const q = await quality(db, group.ids[0], { excludeCcns });
    if (q.status !== 'resolved' || q.facility?.source !== QUALITY_SOURCE || q.facility.ccn !== group.ccn) continue;
    group.release = q.freshness.qualityRelease.releaseKey;
    group.visits = score(q, 'H_011_01_OBSERVED');
    group.recommend = score(q, 'RECOMMEND_TBV');
  }
  return { month:range.month, activity:counts(null), locations, cmsEnabled:!!quality, groups:[...groups.values()] };
}
module.exports = { buildPortfolio };
