// Rebuild with CMS_HOSPICE_ARCHIVE=reports/cms-archive/hospice/YYYY-MM-DD node scripts/cms-build-location-data.js --arizona-only
// The dated editorial interpretation must be reviewed when the source changes.
const fs = require('node:fs');
const path = require('node:path');
const url = 'https://www.besthospice.com/guides/arizona-hospice-quality-report';
const esc = value => String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('"','&quot;');
function render(summary) {
  const a=summary.arizona;
  const places=Object.entries(summary.places).filter(([,d])=>d.state==='AZ'&&d.scope==='city')
    .sort(([,l],[,r])=>l.label.localeCompare(r.label));
  if (!a || !places.length || a.both!==a.stars || a.recommendations<=a.stars || a.total<a.recommendations)
    throw Error('Check survey overlap before building the public report');
  const extra=a.recommendations-a.both;
  const missing=a.total-a.recommendations;
  const title='Arizona Hospice Quality Report | Family Ratings and Recommendations';
  const description=`Among ${a.total} Arizona hospice records, ${extra} have caregiver recommendations but no star rating. Compare Medicare data in ${places.length} areas and download the findings.`;
  const release = new Date(a.release+'T00:00:00Z').toLocaleDateString('en-US',{month:'long',day:'numeric',year:'numeric',timeZone:'UTC'});
  const rows=places.map(([key,d])=>`<tr><th scope="row"><a href="/${key}#agency-scores">${esc(d.label.split(',')[0])}</a></th><td data-label="Hospices">${d.cohortSize}</td><td data-label="With stars">${d.ratedCount}</td><td data-label="With recommendations">${d.recommendations}</td><td data-label="Recommendations without stars">${d.extraRecommendations}</td></tr>`).join('\n');
  const csv=[['Area','Hospice records','Family star rating available','Recommendation percentage available','Recommendation available without stars','CMS release','Stars period','Recommendation period'],
    ['Arizona',a.total,a.stars,a.recommendations,extra],
    ...places.map(([,d])=>[d.label.split(',')[0],d.cohortSize,d.ratedCount,d.recommendations,d.extraRecommendations])]
    .map((row,i)=>(i ? row.concat(a.release,a.periods.starRating,a.periods.wouldRecommend):row).join(',')).join('\r\n')+'\r\n';
  const chart=Array.from({length:a.total},(_,i)=>`<circle cx="${6+i%21*13}" cy="${6+Math.floor(i/21)*13}" r="4.8" fill="${i<a.stars?'#1c6050':i<a.recommendations?'#bc5d2c':'#dae2d8'}"/>`).join('');
  const schema={'@context':'https://schema.org','@type':'Report',name:title,url,description,
    author:{'@type':'Organization',name:'Best Hospice and Home Health',url:'https://www.besthospice.com/'},
    spatialCoverage:{'@type':'State',name:'Arizona'},inLanguage:'en-US',datePublished:'2026-12-30',
    citation:['yc9t-dgbk','gxki-hrr8','95rg-2usp'].map(id=>'https://data.cms.gov/provider-data/dataset/'+id)};
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description}">
<link rel="canonical" href="${url}">
<meta property="og:type" content="article">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="https://www.besthospice.com/BestHospiceandHomeHealthNew.png">
<link rel="stylesheet" href="/styles/az-report.css?v=1">
<script type="application/ld+json">${JSON.stringify(schema)}</script>
<script src="/cookie-consent.js?v=2" defer></script>
<script src="/analytics-tracker.js?v=5" defer></script>
<script src="/attribution.js" defer></script>
<script src="/az-report.js" defer></script>
</head>
<body>
<header><a href="/"><img src="/BestHospiceandHomeHealthNew.png" width="196" alt="Best Hospice and Home Health"></a><a href="/compare-hospices.html">Compare by ZIP <span aria-hidden="true">→</span></a></header>
<main>
<section class="hero">
<div><p class="label">Arizona &nbsp; / &nbsp; Medicare data &nbsp; / &nbsp; ${release}</p>
<h1>Arizona hospice<br>quality report</h1>
<p class="lead"><b>${extra} Arizona hospices have family feedback you could miss</b> if you only look for stars. Medicare reports the percentage of surveyed caregivers who would definitely recommend each of these hospices, even though they have no star rating.</p>
<nav><a class="button" href="#areas">Explore ${places.length} areas ↓</a><a href="#methods">How we counted</a></nav></div>
<figure><figcaption>What families can see</figcaption>
<p>One dot per Arizona hospice record</p>
<svg viewBox="0 0 273 ${Math.ceil(a.total/21)*13}" aria-hidden="true">${chart}</svg>
<ul><li><b>${a.stars}</b> Stars and recommendations</li><li><b>${extra}</b> Recommendations only</li><li><b>${missing}</b> Neither measure published</li></ul>
</figure></section>
<section id="areas">
<p class="label">Local comparisons</p>
<h2>Where can you find family feedback?</h2>
<p>Of ${a.total} Arizona hospice records, ${a.recommendations} include a recommendation percentage and ${a.stars} include stars. Select an area to see individual agencies. Each column counts hospices with published data. A higher count does not mean better care.</p>
<div class="table"><table>
<thead><tr><th scope="col">Area</th><th scope="col">Hospices</th><th scope="col">With stars</th><th scope="col">With recommendations</th><th scope="col">Recommendations<br>without stars</th></tr></thead>
<tbody>${rows}</tbody></table></div>
<p class="note">Some agencies appear in several areas. Do not add the rows together. The statewide count includes Arizona offices outside these areas. Confirm coverage and availability directly with the hospice.</p>
<nav><a href="data:text/csv;charset=utf-8,${encodeURIComponent(csv)}" download="arizona-hospice-feedback-${a.release}.csv">Download the comparison (CSV)</a><button type="button" id="print-report" hidden>Print or save as PDF</button></nav>
</section>
<section class="advice">
<div><p class="label">For families</p><h2>When a rating is missing</h2>
<p>A missing rating is not a low score. A hospice may have too few survey responses for a star rating. Learn how <a href="https://www.cms.gov/medicare/quality/hospice/current-measures">CMS measures family experience</a>. If you see 85% under “Recommend,” for example, that is the share of responding caregivers who said they would definitely recommend that hospice.</p></div>
<div><h3>Ask each team the same questions</h3><ol><li>Can you visit at our address, and when could the first visit happen?</li><li>Who answers if we need help tonight? When could someone come to the house?</li><li>What will you teach us before the nurse leaves?</li></ol>
<a class="button" href="/search.html?care=hospice#search-form">Request a free callback →</a></div>
</section>
<section id="methods"><p class="label">Research notes</p><h2>How we counted</h2>
<p>Best Hospice and Home Health matched the <a href="https://data.cms.gov/provider-data/dataset/yc9t-dgbk">CMS hospice directory</a> to the <a href="https://data.cms.gov/provider-data/dataset/gxki-hrr8">CAHPS Hospice Survey</a> by Medicare certification number in the ${release} release. Each Arizona office record counts once statewide by certification number. One organization can hold several numbers.</p>
<p>We counted numeric results for family caregiver stars (SUMMARY_STAR_RATING, ${esc(a.periods.starRating)}) and definite recommendations (RECOMMEND_TBV, ${esc(a.periods.wouldRecommend)}). These measures cover different time periods. We did not estimate missing scores. The figures describe past experiences and cannot predict an individual family’s care.</p>
<p>Each area includes hospices based in that city and other Arizona agencies reporting service in at least one ZIP with a hospice office in the city. For Fountain Hills we used ZIP 85268. The <a href="https://data.cms.gov/provider-data/dataset/95rg-2usp">CMS ZIP file</a> does not establish current service at a particular address. These are comparison groups, not official city boundaries.</p>
<p>We are independent of Medicare and CMS. Inclusion does not require a Best Hospice membership. Paid provider analytics do not influence these results. Only matching participants can receive a care request through our site.</p>
<div class="cite"><h3>Cite this report</h3><p>Best Hospice and Home Health. <cite>Arizona Hospice Quality Report</cite>. Analysis of the ${release} CMS hospice release.</p>
<a href="${url}">${url}</a>
<button type="button" id="cite" hidden>Copy citation</button><span id="copy-status" role="status"></span></div>
</section>
</main>
<footer><a href="/hospice-care/az">Arizona directory</a><a href="/guides/">Family guides</a><a href="/contact.html">Questions and corrections</a><a href="/privacy.html">Privacy</a></footer>
</body></html>\n`;
}
if (require.main===module) {
  const target=path.resolve(__dirname,'../guides/arizona-hospice-quality-report.html');
  fs.writeFileSync(target,render(require('../data/cms-location-summary.json')));
}
module.exports={render};
