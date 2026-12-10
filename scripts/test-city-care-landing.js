const fs = require('fs');
const vm = require('vm');
const assert = require('node:assert/strict');
const src=fs.readFileSync('server.js','utf8');
const code=src.slice(src.indexOf('function renderPageHTML('),src.indexOf('// Genuinely state-specific material'));
const ctx={serviceConfig:{'hospice-care':{name:'Hospice Care',direct:'Care in {cityState}',cost:'Coverage',eligibility:'Discuss eligibility with your clinician.',faq:[]}},stateNameMap:{az:'Arizona'},CANONICAL_DOMAIN:'https://www.besthospice.com',LOCATION_PROVIDER_DISPLAY_LIMIT:20,
 cityStateString:(c)=>c+', Arizona',slugify:s=>s.toLowerCase().replace(/ /g,'-'),locationMetadata:()=>({title:'Care',description:'Care options'}),escapeHtml:s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),renderFAQSchema:()=>null,latestProviderDate:()=>null,renderBreadcrumbList:x=>x,renderProviderSchema:()=>null,renderProviderList:()=>'<p>Provider listings remain below.</p>',renderCmsLocationSection:()=>'',renderComparisonTable:()=>'',renderTrustBlock:()=>'',nearbyCityLinks:()=>[],serviceLocationIndexable:()=>true,fillTemplate:(s,v)=>s.replace(/\{(\w+)\}/g,(_,k)=>v[k]||'')};
vm.createContext(ctx);vm.runInContext(code,ctx);
for(const city of ['Phoenix','Tucson','Scottsdale','Chandler','Mesa','Glendale','Fountain Hills','Tempe']){
 const html=ctx.renderCityPage({serviceKey:'hospice-care',city,state:'az'});
 assert.equal((html.match(/<h1[ >]/g)||[]).length,1);
 if(city==='Tempe')assert.ok(!html.includes('city-zip-form'));
 else{assert.ok(html.includes('class="seo-page patient-landing"'));assert.ok(html.includes('action="/search.html" method="get"'));assert.ok(html.includes('name="zip"'));assert.ok(html.includes('pattern="[0-9]{5}"'));assert.ok(html.includes('Hospice care in '+city));assert.ok(html.includes('id="city-care-guide"'));assert.ok(html.includes('/styles/city-care.css'));
 if(process.argv.includes('--preview'))fs.writeFileSync('/tmp/city-'+city.toLowerCase()+'.html',html.replace(/<script\b[\s\S]*?<\/script>/g,'').replace(/<noscript>[\s\S]*?<\/noscript>/g,''));}
}
const search=fs.readFileSync('search.html','utf8');const snippet=search.slice(search.indexOf('      const incomingZip'),search.indexOf('      const sessionInput'));
for(const [value,want]of [['85001','85001'],['02108','02108'],['850',''],['<script>','']]){const input={value:''};vm.runInNewContext(snippet,{window:{location:{search:'?zip='+encodeURIComponent(value)}},URLSearchParams,document:{getElementById:()=>input}});assert.equal(input.value,want);}
assert.ok(search.includes('id="consent" name="consent" type="checkbox" required'));
console.log('PASS: city targeting, single headings, ZIP handoff validation, consent unchanged and non-pilot isolation');
