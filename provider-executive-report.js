'use strict';

const { CMS_QUALITY_STATUS, QUALITY_SOURCE, MIN_COMPARABLE_PEERS } = require('./cms-hospice-quality');

function reportWindow(now, month) {
  const boundary = n => new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - n, 1));
  const months = Array.from({ length: 12 }, (_, i) => boundary(i + 1).toISOString().slice(0, 7));
  const i = month === undefined ? 0 : months.indexOf(month);
  return i < 0 ? null : {
    months, month: months[i], priorMonth: boundary(i + 2).toISOString().slice(0, 7),
    from: boundary(i + 2), split: boundary(i + 1), until: boundary(i)
  };
}

// Same cohort and outcome definitions as provider-funnel.js, with closed UTC
// calendar months. Deduplicate notification retries before joining outcomes.
async function activityFor(prisma, id, { from, split, until }) {
  // Lead.createdAt stores UTC in a timestamp without time zone. Bind UTC wall
  // time explicitly so the database session time zone cannot shift midnight.
  const rows = await prisma.$queryRaw`
    WITH events AS (
      SELECT "leadId", true AS matched, false AS sent, false AS failed
        FROM "ProviderImpression" WHERE "providerId" = ${id}
      UNION ALL
      SELECT "leadId", false, status = 'sent', status = 'failed'
        FROM "LeadNotification" WHERE "providerId" = ${id}
    ), pairs AS (
      SELECT e."leadId", l."createdAt" >= ${split.toISOString()}::timestamp AS recent,
             bool_or(matched) AS matched, bool_or(sent) AS sent, bool_or(failed) AS failed
      FROM events e JOIN "Lead" l ON l.id = e."leadId"
      WHERE l."createdAt" >= ${from.toISOString()}::timestamp AND l."createdAt" < ${until.toISOString()}::timestamp
      GROUP BY e."leadId", l."createdAt"
    )
    SELECT recent, count(*) FILTER (WHERE matched)::int AS matched,
      count(*) FILTER (WHERE sent)::int AS sent,
      count(*) FILTER (WHERE failed AND NOT sent)::int AS failed,
      count(*) FILTER (WHERE sent AND o.status IN ('contacted','qualified'))::int AS contacted,
      count(*) FILTER (WHERE sent AND o.status = 'admitted')::int AS admitted,
      count(*) FILTER (WHERE sent AND o.status IN ('not_a_fit','no_response'))::int AS closed
    FROM pairs p LEFT JOIN "LeadOutcome" o ON o."leadId" = p."leadId" AND o."providerId" = ${id}
    GROUP BY recent`;
  function totals(recent) {
    const r = rows.find(row => row.recent === recent);
    const { matched = 0, sent = 0, failed = 0, contacted = 0, admitted = 0, closed = 0 } = r || {};
    return { matched, sent, failed, contacted, admitted, closed, pending: sent - contacted - admitted - closed };
  }
  return { current: totals(true), prior: totals(false) };
}

async function priorQuality(prisma, ccn, release) {
  return prisma.$queryRaw`
    WITH previous AS (
      SELECT r.id, r."releaseKey" FROM "CmsRelease" r
      WHERE r.source = ${QUALITY_SOURCE} AND r."releaseKey" < ${release}
        AND EXISTS (SELECT 1 FROM "CmsFacilityMeasure" m WHERE m."releaseId" = r.id AND m.source = r.source)
      ORDER BY r."releaseKey" DESC LIMIT 1
    )
    SELECT p."releaseKey", m."measureCode", m."valueNumeric", m."periodStart", m."periodEnd"
    FROM previous p
    LEFT JOIN "CmsFacility" f ON f.source = ${QUALITY_SOURCE} AND f.ccn = ${ccn}
    LEFT JOIN "CmsFacilityMeasure" m ON m."facilityId" = f.id AND m."releaseId" = p.id
      AND m.source = f.source AND NOT m.suppressed AND m."valueNumeric" IS NOT NULL`;
}

function movement(m, old) {
  if (!old || !Number.isFinite(old.valueNumeric) || !m.period || !old.periodStart || !old.periodEnd) return { kind: 'unavailable' };
  const start = old.periodStart.toISOString().slice(0, 10);
  const end = old.periodEnd.toISOString().slice(0, 10);
  const previous = { start, end, value: old.valueNumeric };
  if (start === m.period.start && end === m.period.end) {
    return { kind: previous.value === m.provider.value ? 'repeated' : 'revised', previous };
  }
  const duration = period => Date.parse(period.end) - Date.parse(period.start);
  if (m.period.start <= start || m.period.end <= end || Math.abs(duration(m.period) - duration(previous)) > 7 * 86400000) {
    return { kind: 'different' };
  }
  return { kind: 'newer', previous };
}

async function qualityFor(prisma, id, quality) {
  if (!quality) return { status: 'disabled' };
  const q = await quality(prisma, id);
  if (q.status !== CMS_QUALITY_STATUS.RESOLVED || q.facility?.source !== QUALITY_SOURCE || !q.facility.ccn) {
    if (q.status === CMS_QUALITY_STATUS.UNSUPPORTED_CARE_TYPE) return { status: 'unsupported' };
    return { status: q.status === CMS_QUALITY_STATUS.NO_QUALITY_DATA ? 'unpublished' : 'unavailable' };
  }
  const release = q.freshness.qualityRelease.releaseKey;
  const previous = await priorQuality(prisma, q.facility.ccn, release);
  const measures = q.measures.filter(m => m.provider.published && !m.provider.suppressed && Number.isFinite(m.provider.value)).map(m => {
    const lower = m.direction === 'lower_better';
    const peers = m.peers;
    const sensitive = (m.overlapChecks || []).some(c=>c.comparableCount>=MIN_COMPARABLE_PEERS &&
      Number.isFinite(c.median) && Math.sign(m.provider.value-c.median)!==Math.sign(m.provider.value-peers?.median));
    const result = {
      contextOnly: sensitive || m.measureCode === 'H_012_09_OBSERVED' || !m.period?.start || !m.period.end,
      code: m.measureCode, label: m.shortLabel, unit: m.unitLabel, lower, period: m.period, value: m.provider.value,
      change: movement(m, previous.find(r => r.measureCode === m.measureCode))
    };
    if (m.comparisonAllowed && peers?.comparableCount >= MIN_COMPARABLE_PEERS && Number.isFinite(peers.median)
        && ['lower_better', 'higher_better'].includes(m.direction)) {
      const ahead = lower ? peers.lowerThanProvider : peers.higherThanProvider;
      const behind = lower ? peers.higherThanProvider : peers.lowerThanProvider;
      result.peer = { total: peers.comparableCount, rank: 1 + ahead, ties: peers.equalToProvider,
        median: peers.median, favorable: m.favorable, ahead, behind };
    }
    return result;
  });
  // Use the same direction-aware peer share and tie-breaks as Market Intelligence.
  function top(favorable, key, limit) {
    return measures.filter(m => !m.contextOnly && m.peer?.favorable === favorable)
      .sort(({peer:a}, {peer:b}) => b[key] / b.total - a[key] / a.total || b[key] - a[key])
      .slice(0, limit).map(m => m.code);
  }
  return { status: 'ok', release, priorRelease: previous[0]?.releaseKey || null, facility: q.facility.name,
    ccn: q.facility.ccn, minimum: MIN_COMPARABLE_PEERS, measures, omitted: q.measures.length - measures.length,
    priorities: top(false, 'ahead', 3), strengths: top(true, 'behind', 3) };
}

async function buildExecutiveReport(prisma, provider, { month, now = new Date(), funnel, quality }) {
  const range = reportWindow(now, month);
  if (!range) return null;
  const { months, priorMonth } = range;
  const [activity, cms] = await Promise.all([
    funnel ? activityFor(prisma, provider.id, range) : null,
    qualityFor(prisma, provider.id, quality)
  ]);
  return { generated: now.toISOString(), location: provider.name, address: provider.address,
    month: range.month, priorMonth, months, activity, cms };
}

module.exports = { buildExecutiveReport, reportWindow, movement };
