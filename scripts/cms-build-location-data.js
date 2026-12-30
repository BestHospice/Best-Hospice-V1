#!/usr/bin/env node
/**
 * Precompute the CMS summary a location page renders, for an explicit list of
 * places, into a small committed artifact.
 *
 * Why precompute: the normalized CMS artifact is ~6 MB and lives in gitignored
 * reports/, so production cannot read it. Rather than shipping 6 MB or fetching
 * at runtime, this emits only the numbers the page actually shows, only for
 * places we have deliberately enabled. Regenerate after each CMS release.
 *
 *   CMS_HOSPICE_ARCHIVE=reports/cms-archive/hospice/2026-11-05 node scripts/cms-build-location-data.js --arizona-only
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SRC = process.env.CMS_NORMALIZED_FILE || path.join(ROOT, 'reports', 'cms-normalized.json');
const OUT = path.join(ROOT, 'data', 'cms-location-summary.json');

// Places enabled for CMS enrichment, keyed exactly as they appear in the URL.
// Adding a place here is a deliberate act: it puts new content on a live,
// indexed page. Start small and measure.
const ENABLED = [
  // Pilot set. Chosen to span state and city scope, pages with and without
  // participating providers, and the best and worst CAHPS density available.
  { key: 'hospice-care/tucson-az',   scope: 'city',  city: 'TUCSON',  state: 'AZ', label: 'Tucson, Arizona' },
  { key: 'hospice-care/phoenix-az',  scope: 'city',  city: 'PHOENIX', state: 'AZ', label: 'Phoenix, Arizona' },
  ...['Chandler', 'Fountain Hills', 'Glendale', 'Mesa', 'Scottsdale', 'Payson', 'Yuma'].map(city => ({
    key: 'hospice-care/' + city.toLowerCase().replace(/ /g, '-') + '-az',
    scope: 'city', city: city.toUpperCase(), state: 'AZ', label: city + ', Arizona',
    // No CMS office in town. Use the local directory address ZIP for reported service.
    ...(city === 'Fountain Hills' ? { serviceZip: '85268' } : {})
  })),
  { key: 'hospice-care/salem-or',    scope: 'city',  city: 'SALEM',   state: 'OR', label: 'Salem, Oregon' },
  { key: 'hospice-care/ut',          scope: 'state',                  state: 'UT', label: 'Utah' },
  { key: 'hospice-care/pa',          scope: 'state',                  state: 'PA', label: 'Pennsylvania' },

  { key: 'hospice-care/nj',          scope: 'state',                  state: 'NJ', label: 'New Jersey' },
  { key: 'hospice-care/md',          scope: 'state',                  state: 'MD', label: 'Maryland' },
  { key: 'hospice-care/tn',          scope: 'state',                  state: 'TN', label: 'Tennessee' },
  { key: 'hospice-care/al',          scope: 'state',                  state: 'AL', label: 'Alabama' },
  { key: 'hospice-care/silver-spring-md', scope: 'city', city: 'SILVER SPRING', state: 'MD', label: 'Silver Spring, Maryland' }
];

const data = process.env.CMS_HOSPICE_ARCHIVE ? require('./cms-ingest').build() : JSON.parse(fs.readFileSync(SRC, 'utf8'));
const H = Object.values(data.hospices);
const avg = (xs) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null);
const r1 = (v) => (v == null ? null : Math.round(v * 10) / 10);

function cohort(p) {
  if (p.scope === 'state') {
    // At state scope every hospice in the state is "based here", so the
    // in-city-first ordering used for city pages is a no-op.
    const c = H.filter((h) => h.state === p.state);
    return { located: c, all: c };
  }
  const located = H.filter((h) => h.city === p.city && h.state === p.state);
  const zips = new Set(located.map((h) => h.zip).filter(Boolean));
  if (p.serviceZip) zips.add(p.serviceZip);
  const seen = new Set(located.map((h) => h.ccn));
  // CMS service-area ZIPs are self-reported, so restrict to in-state; an
  // agency hundreds of miles away must not read as a local option.
  const serving = H.filter((h) => !seen.has(h.ccn) && h.state === p.state && h.servesZips.some((z) => zips.has(z)));
  return { located, all: located.concat(serving) };
}

// --arizona-only preserves the period and data on unrelated pages.
const arizonaOnly = process.argv.includes('--arizona-only');
const out = arizonaOnly ? JSON.parse(fs.readFileSync(OUT, 'utf8')) : { generated: new Date().toISOString(), measurePeriod: data.measurePeriod, places: {} };
// Read one verified snapshot for all Arizona pages. Do not mix the older
// normalized file with a newer statewide report.
if (!data.releaseKey || !['starRating','wouldRecommend','visitsLastDays','hciOverall'].every(k=>data.periods?.[k])) {
  throw Error('Set CMS_HOSPICE_ARCHIVE to the complete CMS release directory before rebuilding.');
}
const az = H.filter(h=>h.state==='AZ');
if (!az.length || new Set(az.map(h=>h.ccn)).size!==az.length) throw Error('Incomplete Arizona roster');
const hasStar = h=>h.cahps.starRating!=null;
const hasRec = h=>h.cahps.wouldRecommend!=null;
out.arizona = {
  release:data.releaseKey, periods:data.periods, total:az.length,
  stars:az.filter(hasStar).length, recommendations:az.filter(hasRec).length,
  both:az.filter(h=>hasRec(h)&&hasStar(h)).length,
  hci:az.filter(h=>h.measures.hciOverall!=null).length,
  visits:az.filter(h=>h.measures.visitsLastDays!=null).length
};

for (const p of ENABLED) {
  if (arizonaOnly && p.state !== 'AZ') continue;
  const { located, all } = cohort(p);
  if (!all.length || !data.measurePeriod) throw Error('Incomplete market data for ' + p.key);
  const hci = all.map((h) => h.measures.hciOverall).filter((v) => v != null);
  const vld = all.map((h) => h.measures.visitsLastDays).filter((v) => v != null);
  const rated = all.filter((h) => h.cahps.starRating != null)
    .sort((a, b) => (located.includes(b) - located.includes(a))
      || b.cahps.starRating - a.cahps.starRating
      || (b.cahps.wouldRecommend || 0) - (a.cahps.wouldRecommend || 0));
  const own = all.reduce((m, h) => { const k = h.ownership || 'Not reported to CMS'; m[k] = (m[k] || 0) + 1; return m; }, {});
  const sb = data.benchmarks.state[p.state] || {};
  const nb = data.benchmarks.national;

  out.places[p.key] = {
    ...(arizonaOnly ? { measurePeriod: data.measurePeriod } : {}),
    ...(p.serviceZip ? { serviceZip: p.serviceZip } : {}),
    label: p.label,
    state: p.state,
    scope: p.scope,
    cohortSize: all.length,
    basedHere: located.length,
    routineHomeCareOnly: all.filter((h) => h.measures.routineHomeCareOnly === 'Yes').length,
    levelsReported: all.filter((h) => h.measures.routineHomeCareOnly != null).length,
    hciLocal: r1(avg(hci)), hciCount: hci.length,
    hciState: r1(sb.hciOverall), hciNational: r1(nb.hciOverall),
    vldLocal: r1(avg(vld)), vldCount: vld.length,
    vldState: r1(sb.visitsLastDays), vldNational: r1(nb.visitsLastDays),
    ownership: Object.entries(own).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ type: k, n: v })),
    ratedCount: rated.length,
    // Keep the statewide denominator separate. City groups overlap.
    ...(p.scope === 'city' && p.state === 'AZ' ? {
      recommendations: all.filter(hasRec).length,
      extraRecommendations: all.filter(h=>hasRec(h)&&!hasStar(h)).length,
      agencies: all.slice().sort((a, b) => a.name.localeCompare(b.name)).map(h => ({
        name: h.name, city: h.city, hci: r1(h.measures.hciOverall),
        recommend:h.cahps.wouldRecommend ?? null,
        visits: r1(h.measures.visitsLastDays), star: h.cahps.starRating ?? null
      }))
    } : {}),
    // Top-rated by CAHPS. These are CMS records, never participating providers.
    topRated: rated.slice(0, 8).map((h) => ({
      name: h.name, city: h.city, state: h.state, ownership: h.ownership,
      star: h.cahps.starRating, recommend: h.cahps.wouldRecommend,
      hci: r1(h.measures.hciOverall), local: located.includes(h)
    }))
  };
}

const report = require('./build-arizona-report').render(out);
fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, JSON.stringify(out, null, 2));
fs.writeFileSync(path.join(ROOT,'guides','arizona-hospice-quality-report.html'),report);
const bytes = fs.statSync(OUT).size;
console.log(`wrote ${path.relative(ROOT, OUT)} (${(bytes / 1024).toFixed(1)} KB) for ${Object.keys(out.places).length} place(s)`);
for (const [k, v] of Object.entries(out.places)) {
  console.log(`  ${k}: ${v.cohortSize} hospices (${v.basedHere} based there), ${v.ratedCount} rated, ${v.routineHomeCareOnly}/${v.levelsReported} routine-home-care-only`);
  console.log(`     HCI local ${v.hciLocal} / ${v.state} ${v.hciState} / US ${v.hciNational}   visits ${v.vldLocal}% / ${v.vldState}% / ${v.vldNational}%`);
}
