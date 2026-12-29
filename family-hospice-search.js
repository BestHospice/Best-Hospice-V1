'use strict';

// Read only the public CMS tables. A certification is not a Best Hospice account.
// A newer quality import must never attach older scores to a different roster.
const validZip = value => typeof value === 'string' && /^[0-9]{5}$/.test(value) && value !== '00000';

async function lookup(prisma, zip) {
  if (!validZip(zip)) throw new TypeError('Invalid ZIP');
  const rows = await prisma.$queryRaw`
    WITH current_release AS (
      SELECT r.id, r."releaseKey"
      FROM "CmsRelease" r
      WHERE r.source = 'cms_hospice'
        AND EXISTS (SELECT 1 FROM "CmsFacility" f
                    WHERE f."lastSeenReleaseId" = r.id AND f.source = r.source)
      ORDER BY r."releaseKey" DESC LIMIT 1
    )
    SELECT rel."releaseKey" AS release, f.ccn, f.name, f.city, f.state, f.zip,
           m."measureCode" AS code, m."valueNumeric" AS value, m.suppressed,
           to_char(m."periodStart", 'YYYY-MM-DD') AS start,
           to_char(m."periodEnd", 'YYYY-MM-DD') AS end_date
    FROM current_release rel
    LEFT JOIN "CmsFacilityServiceArea" sa
      ON sa.source = 'cms_hospice' AND sa.zip = ${zip}
     AND sa."lastSeenReleaseId" = rel.id
    LEFT JOIN "CmsFacility" f ON f.id = sa."facilityId"
     AND f.source = sa.source AND f."lastSeenReleaseId" = rel.id
    LEFT JOIN "CmsFacilityMeasure" m ON m."facilityId" = f.id
     AND m."releaseId" = rel.id AND m.source = f.source
     AND m."measureCode" IN ('RECOMMEND_TBV','SUMMARY_STAR_RATING')
    WHERE EXISTS (SELECT 1 FROM "CmsFacilityServiceArea" a
                  WHERE a."lastSeenReleaseId" = rel.id AND a.source = 'cms_hospice')
    ORDER BY f.name, f.ccn
  `;
  return publicResults(rows);
}

function publicResults(rows) {
  const release = rows[0]?.release;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(release)) throw new Error('Missing CMS roster');
  const offices = new Map();
  const periods = { stars: null, recommend: null };
  const inconsistent = new Set();
  for (const row of rows) {
    if (!row.ccn) continue;
    if (!offices.has(row.ccn)) {
      const { ccn, name, city, state, zip } = row;
      offices.set(ccn, { ccn, name, city, state, zip, stars: null, recommend: null });
    }
    const key = row.code === 'RECOMMEND_TBV' ? 'recommend'
      : row.code === 'SUMMARY_STAR_RATING' ? 'stars' : null;
    if (!key || row.suppressed !== false) continue;
    const { value, start, end_date: end } = row;
    if (!Number.isInteger(value) || (key === 'stars' ? value < 1 || value > 5 : value < 0 || value > 100)) continue;
    if (!start || !end || start > end) continue;
    if (periods[key] && (periods[key].start !== start || periods[key].end !== end)) inconsistent.add(key);
    periods[key] = { start, end };
    offices.get(row.ccn)[key] = value;
  }
  // Suppress a whole column rather than comparing unlike periods.
  for (const key of inconsistent) {
    periods[key] = null;
    for (const item of offices.values()) item[key] = null;
  }
  // Missing measurement rows are distinct from CMS publishing a suppressed cell.
  const awaitingScores = offices.size > 0 && rows.every(row => !row.code);
  return { release, periods, awaitingScores, offices: [...offices.values()] };
}

function registerFamilySearch(app, prisma) {
  let pending = 0;
  app.post('/api/public/hospice-comparison', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const zip = req.body?.zip;
    if (!validZip(zip) || Object.keys(req.body).length !== 1) return res.status(400).json({ error: 'invalid_zip' });
    // Keep the public lookup from exhausting the pool used by care requests.
    if (pending >= 4) return res.status(503).json({ error: 'busy' });
    pending++;
    try {
      return res.json(await lookup(prisma, zip));
    } catch {
      return res.status(503).json({ error: 'temporarily_unavailable' });
    } finally {
      pending--;
    }
  });
}

module.exports = { registerFamilySearch, lookup, publicResults, validZip };
