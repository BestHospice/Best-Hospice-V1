const fs = require('fs');
const vm = require('vm');
const assert = require('node:assert/strict');
const src=fs.readFileSync('server.js','utf8');
const cmsCode = src.slice(src.indexOf('const cmsName ='), src.indexOf('// One limit for both'));
const code=cmsCode + '\n' + src.slice(src.indexOf('function renderPageHTML('),src.indexOf('// Genuinely state-specific material'));
const ctx={cmsLocationSummary:require('../data/cms-location-summary.json'),arizonaCareGuides:require('../data/arizona-care-guides.json'),serviceConfig:{'hospice-care':{name:'Hospice Care',direct:'Care in {cityState}',cost:'Coverage',eligibility:'Discuss eligibility with your clinician.',faq:[]}},stateNameMap:{az:'Arizona'},CANONICAL_DOMAIN:'https://www.besthospice.com',LOCATION_PROVIDER_DISPLAY_LIMIT:20,
 cityStateString:(c)=>c+', Arizona',slugify:s=>s.toLowerCase().replace(/ /g,'-'),locationMetadata:()=>({title:'Care',description:'Care options'}),escapeHtml:s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),renderFAQSchema:()=>null,latestProviderDate:()=>null,renderBreadcrumbList:x=>x,renderProviderSchema:()=>null,renderProviderList:()=>'<p>Provider listings remain below.</p>',renderCmsLocationSection:()=>'',renderComparisonTable:()=>'',renderTrustBlock:()=>'',nearbyCityLinks:()=>[],serviceLocationIndexable:()=>true,fillTemplate:(s,v)=>s.replace(/\{(\w+)\}/g,(_,k)=>v[k]||'')};
vm.createContext(ctx);vm.runInContext(code,ctx);
for(const city of ['Phoenix','Tucson','Scottsdale','Chandler','Mesa','Glendale','Fountain Hills','Payson','Yuma','Tempe']){
 const html=ctx.renderCityPage({serviceKey:'hospice-care',city,state:'az'});
 assert.equal((html.match(/src="\/attribution.js"/g)||[]).length,1);
 assert.ok(!html.includes('connect.facebook.net') && !html.includes('www.googletagmanager.com'));
 const embedded = !['Tempe','Payson','Yuma'].includes(city);
 const directLink = html.indexOf('href="/search.html?care=hospice#search-form"');
 assert.ok(html.includes('/compare-hospices.html#directory-search'));
 if (city === 'Tempe') {
   assert.ok(directLink >= 0);
 } else {
   const slug=ctx.slugify(city)+'-az';
   const guide=ctx.arizonaCareGuides[slug];
   const summary=ctx.cmsLocationSummary.places['hospice-care/'+slug];
   assert.ok(html.includes(ctx.escapeHtml(guide.compareQuestion)) && html.includes(ctx.escapeHtml(guide.compareAnswer)));
   assert.ok(html.includes(ctx.escapeHtml(guide.callTip)));
   assert.ok(html.includes('class="city-care-card" href="#agency-scores"'));
   assert.equal((html.match(/class="az-pair" hidden/g)||[]).length,1);
   assert.equal((html.match(/<select autocomplete="off">/g)||[]).length,2);
   const rates=summary.agencies.flatMap(h=>h.recommend==null?[]:[h.recommend]).sort((a,b)=>a-b);
   const median=(rates[Math.floor((rates.length-1)/2)]+rates[Math.floor(rates.length/2)])/2;
   assert.ok(html.includes('median recommendation score was <strong>'+median+'%</strong>'));
   assert.ok(!/undefined|NaN|noindex/.test(html));
   assert.ok(summary.cohortSize>0 && summary.hciCount>0 && summary.vldCount>0);
   assert.ok(html.includes('id="medicare-comparison"') && html.includes('href="#medicare-comparison"'));
   if (['Yuma', 'Payson'].includes(city)) {
     assert.ok(html.includes(guide.description));
     assert.equal(summary.agencies.length, summary.cohortSize);
     assert.equal((html.match(/<th scope="row">/g)||[]).length,summary.cohortSize);
     assert.ok(html.includes('Unavailable') && !html.includes('null%'));
     for (const name of ['how-to-pay-for-hospice-care-arizona','veteran-hospice-care-arizona','palliative-care-vs-hospice-arizona']) {
       assert.ok(fs.readFileSync('guides/'+name+'.html','utf8').includes('/hospice-care/'+slug));
     }
   }
   assert.ok(html.includes(guide.url) && html.includes(guide.title.replace('{count}',String(summary.cohortSize))) && html.includes(guide.question));
   assert.ok(html.includes(summary.measurePeriod) && html.includes(summary.cohortSize + ' Medicare-certified hospices'));
   assert.ok(html.includes('href="tel:+12057391592" data-care-call'));
   assert.ok(!html.includes('A Phoenix or Tucson office'));
   assert.ok(guide.related.every(slug=>ctx.arizonaCareGuides[slug]));
   assert.equal(html.includes('data-zip-first'),city==='Phoenix');
   assert.equal(html.includes('src="/phoenix-care.js?v=2"'),city==='Phoenix');
   if (embedded) {
     assert.ok(html.includes('src="/analytics-tracker.js?v=5"'));
     assert.equal(directLink, -1);
     assert.match(html, /href="#search-form"/);
     assert.equal((html.match(/<form /g)||[]).length,1);
     assert.match(html, /action="\/search-results.html" method="post" data-city-request/);
     assert.ok(html.includes('Hospice care <em>in '+city+'</em>'));
     assert.ok(html.indexOf('data-city-request') < html.indexOf('class="city-care-side"'));
     assert.ok(html.includes('src="/care-contact.js?v=5"'));
     assert.match(html, /name="contactPhone"[^>]+required/);
     assert.match(html, /name="careScope" required>\s*<option value="hospice"/);
     assert.match(html, /<label class="request-scope"><span class="city-scope-label">Who may contact you\?<\/span>/);
     const compareIndex = html.indexOf('class="city-care-card" href="#agency-scores"');
     assert.ok(html.indexOf('</form>') < compareIndex && compareIndex < html.indexOf('data-care-tools'));
     assert.ok(html.includes('id="agency-scores"'));
     assert.ok(html.includes('src="/care-options.js?v=1"'));
     assert.match(html, /name="timeline" required/);
     assert.match(html, /name="consent" type="checkbox" required>/);
     assert.doesNotMatch(html,/name="contact(Name|Email)"[^>]*required/);
     assert.ok(!html.includes('city-zip-form'));
   } else assert.ok(directLink >= 0 && directLink < html.indexOf('class="city-zip-form"'), 'Direct request link precedes the ZIP option');
 }
 assert.equal((html.match(/<h1[ >]/g)||[]).length,1);
 if(city==='Tempe')assert.ok(!html.includes('city-zip-form'));
 else{assert.ok(html.includes('class="seo-page patient-landing"'));if(!embedded)assert.ok(html.includes('action="/search.html" method="get"'));assert.ok(html.includes('name="zip"'));assert.ok(html.includes('pattern="[0-9]{5}"'));if(!embedded)assert.ok(html.includes('Hospice care in '+city));assert.ok(html.includes('id="city-care-guide"'));assert.ok(html.includes('/styles/city-care.bundle.css'));
   assert.equal((html.match(/rel="stylesheet"/g)||[]).length,1);
   assert.doesNotMatch(html,/fonts\.googleapis|fonts\.gstatic/);
   assert.match(html,/class="brand-logo" srcset="[^"]+" sizes="[^"]+" width="960" height="308"/);
 if(process.argv.includes('--preview'))fs.writeFileSync('/tmp/city-'+city.toLowerCase()+'.html',html.replace(/<script\b[\s\S]*?<\/script>/g,'').replace(/<noscript>[\s\S]*?<\/noscript>/g,''));}
}
Object.assign(ctx,{normalizeProviderCitySpelling:p=>p,renderStateEnrichment:()=>'',renderSimpleFaqItems:()=>''});
vm.runInContext(src.slice(src.indexOf('function renderStatePage('),src.indexOf('function renderHubPage(')),ctx);
const stateHtml=ctx.renderStatePage({serviceKey:'hospice-care',state:'az'});
for (const slug of Object.keys(ctx.arizonaCareGuides)) {
  assert.ok(stateHtml.includes('href="/hospice-care/'+slug+'"'));
}
assert.ok(!ctx.renderStatePage({serviceKey:'hospice-care',state:'al'}).includes('Compare Arizona hospices by city'));
const search=fs.readFileSync('search.html','utf8');const snippet=search.slice(search.indexOf('      const incomingZip'),search.indexOf('    })();',search.indexOf('      const incomingZip')));
assert.ok(search.includes('<form id="search-form" class="search" action="search-results.html" method="post">'));
for(const [value,want]of [['85001','85001'],['02108','02108'],['850',''],['<script>','']]){const input={value:''};vm.runInNewContext(snippet,{window:{location:{search:'?zip='+encodeURIComponent(value)}},URLSearchParams,document:{getElementById:()=>input}});assert.equal(input.value,want);}
assert.deepEqual(cityOptions(ctx.renderCityPage({serviceKey:'hospice-care',city:'Phoenix',state:'az'})),cityOptions(search));
function cityOptions(markup) {
  return [...markup.match(/<select[^>]*name="timeline"[\s\S]*?<\/select>/)[0].matchAll(/<option[^>]*>(.*?)<\/option>/g)].map(x=>x[1]);
}
assert.ok(search.includes('id="consent" name="consent" type="checkbox" required'));
console.log('PASS: city targeting, single headings, ZIP handoff validation, consent unchanged and non-pilot isolation');

// A paid landing visit must keep its source when the ZIP form navigates away.
const cityHtml=ctx.renderCityPage({serviceKey:'hospice-care',city:'Tucson',state:'az'});
for(const file of ['cookie-consent.js','analytics-tracker.js','attribution.js','marketing-consent-loader.js']){
 assert.ok(cityHtml.includes(`src="/${file}`),`Missing landing script: ${file}`);
}
assert.ok(!cityHtml.includes('<script async src="https://www.googletagmanager.com/gtag/js'));
const stored=new Map([["bhhh_cookie_consent_v1","granted"]]);
const localStorage={getItem:k=>stored.get(k)||null,setItem:(k,v)=>stored.set(k,v),removeItem:k=>stored.delete(k)};
const attribution=fs.readFileSync('attribution.js','utf8');
const landingWindow={localStorage,sessionStorage:localStorage,addEventListener(){},location:{pathname:'/hospice-care/tucson-az',search:'?gclid=synthetic-click&utm_campaign=pilot'}};
vm.runInNewContext(attribution,{window:landingWindow,document:{referrer:'https://www.google.com/'},URL,URLSearchParams,Date});
const formWindow={localStorage,sessionStorage:localStorage,addEventListener(){},location:{pathname:'/search.html',search:'?zip=85712'}};
vm.runInNewContext(attribution,{window:formWindow,document:{referrer:'https://www.besthospice.com/hospice-care/tucson-az'},URL,URLSearchParams,Date});
assert.equal(formWindow.bhAttribution().gclid,'synthetic-click');
assert.equal(formWindow.bhAttribution().first.campaign,'pilot');
assert.equal(formWindow.bhAttribution().first.landingPage,'/hospice-care/tucson-az');
const appended=[];
vm.runInNewContext(fs.readFileSync('marketing-consent-loader.js','utf8'),{
 window:{location:{origin:'https://www.besthospice.com',pathname:'/hospice-care/tucson-az'},addEventListener:()=>{}},
 localStorage:{getItem:()=> 'denied'},document:{head:{appendChild:x=>appended.push(x)}}
});
assert.equal(appended.length,0,'Marketing tags must not load after declined consent');
console.log('PASS: ad source survives ZIP handoff; city measurement scripts present; marketing respects declined consent');

// The landing stylesheet is assembled from the site's existing layers. Guard
// against a new remote dependency, broken relative URLs or missing deploy assets.
const bundle = require('./lib/city-styles').cityStyles();
assert.doesNotMatch(bundle, /@import|fonts\.googleapis|fonts\.gstatic/);
for (const selector of ['.request-scope', '.brand-logo', '.cms-lookup', '.city-request-layout']) {
  assert.ok(bundle.includes(selector), 'Missing styles for ' + selector);
}
const fontPaths = new Set();
for (const [,url] of bundle.matchAll(/url\(['"]?([^'")]+)['"]?\)/g)) {
  if (url.startsWith('data:')) continue;
  assert.ok(url.startsWith('/'), 'Bundled CSS needs root-relative paths');
  assert.ok(fs.existsSync('.' + url), 'Missing ' + url);
  if (url.endsWith('.woff2')) fontPaths.add(url);
}
assert.ok(fontPaths.size > 0);
const landing = ctx.renderCityPage({serviceKey:'hospice-care',city:'Tucson',state:'az'});
for (const html of [landing, fs.readFileSync('index.html','utf8'), fs.readFileSync('compare-hospices.html','utf8')]) {
  for (const [,file] of html.matchAll(/rel="preload" href="([^"]+)" as="font"/g)) assert.ok(fontPaths.has(file));
  const candidates = html.match(/srcset="([^"]+)"/)[1].split(', ');
  assert.ok(candidates.length > 1);
  for (const item of candidates) assert.ok(fs.existsSync('.' + item.split(' ')[0]), item);
}
console.log('PASS: local fonts, logo sizes and city page stylesheet dependencies');
