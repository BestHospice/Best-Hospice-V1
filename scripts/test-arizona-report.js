const fs = require('node:fs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const data = require('../data/cms-location-summary.json');
const {render} = require('./build-arizona-report');
const page = fs.readFileSync('guides/arizona-hospice-quality-report.html','utf8');
const path = '/guides/arizona-hospice-quality-report';
assert.equal(render(data),page);
assert.ok(!/noindex|undefined|null%|NaN/.test(page));
const a=data.arizona;
assert.equal((page.match(/<circle /g)||[]).length,a.total);
assert.equal((page.match(/fill="#bc5d2c"/g)||[]).length,a.recommendations-a.both);
const csv=decodeURIComponent(page.match(/href="data:text\/csv;charset=utf-8,([^"]+)"/)[1]).trim().split('\r\n');
const places=Object.entries(data.places).filter(([,v])=>v.state==='AZ'&&v.scope==='city');
assert.equal(csv.length,places.length+2);
assert.deepEqual(csv[1].split(',').slice(1,5).map(Number),[a.total,a.stars,a.recommendations,a.recommendations-a.both]);
assert.ok(page.includes('rel="canonical" href="https://www.besthospice.com'+path+'"'));
assert.equal(JSON.parse(page.match(/<script type="application\/ld\+json">(.+?)<\/script>/)[1]).url,'https://www.besthospice.com'+path);
for(const [key,d] of places){
  assert.ok(page.includes('href="/'+key+'#agency-scores"'));
  assert.ok(d.agencies.length===d.cohortSize);
  assert.equal(d.agencies.filter(h=>h.star!=null).length,d.ratedCount);
  assert.equal(d.agencies.filter(h=>h.recommend!=null).length,d.recommendations);
  assert.equal(d.agencies.filter(h=>h.recommend!=null&&h.star==null).length,d.extraRecommendations);
  assert.ok(csv.some(s=>s.startsWith([d.label.split(',')[0],d.cohortSize,d.ratedCount,d.recommendations,d.extraRecommendations].join(',')+',')));
  for (const h of d.agencies) {
    for(const [field,max] of Object.entries({hci:10,visits:100,star:5,recommend:100}))
      assert(h[field]===null || Number.isFinite(h[field]) && h[field]>=0 && h[field]<=max);
  }
}
for (const file of ['sitemap.html','education.html','compare-hospices.html','guides/index.html','guides/how-to-choose-hospice-provider.html','guides/how-to-pay-for-hospice-care-arizona.html','guides/hospice-care-tucson-arizona.html','guides/hospice-care-phoenix-arizona.html'])
  assert.ok(fs.readFileSync(file,'utf8').includes('href="'+path+'"'),file);
const src=fs.readFileSync('server.js','utf8');
let redirect;
const start=src.indexOf('app.get(/^\\/cities\\/hospice-care-');
assert.ok(start>0);
vm.runInNewContext(src.slice(start,src.indexOf('\n});',start)+4),{arizonaCareGuides:require('../data/arizona-care-guides.json'),app:{get:(re,fn)=>redirect={re,fn}}});
for(const suffix of ['.html',''])for(const [key] of places){
  const old='/cities/'+key.replace('/','-')+suffix;
  const match=redirect.re.exec(old);
  assert.ok(match);
  const result=redirect.fn({params:[match[1]],originalUrl:old+'?utm_source=example'},{redirect:(code,to)=>[code,to]});
  assert.deepEqual(result,[301,'/'+key+'?utm_source=example']);
}
const input={},status={},field={hidden:true,querySelector:k=>k==='input'?input:status};
const rows=['Red Hills','Green Hills','Green Lake'].map(textContent=>({querySelector:()=>({textContent})}));
const box={querySelector:()=>field,querySelectorAll:()=>rows,addEventListener(){}};
input.value='green lake';input.addEventListener=(_,fn)=>input.filter=fn;
vm.runInNewContext(fs.readFileSync('az-agencies.js','utf8'),{document:{querySelector:s=>s==='.az-agencies'?box:null},location:{hash:'#agency-scores'},window:{addEventListener(){}}});
assert.ok(box.open && !field.hidden);
assert.deepEqual(rows.map(r=>r.hidden),[true,true,false]);
input.value='';input.filter();assert.equal(status.textContent,'3 of 3 shown');
console.log('PASS: report, CSV, nine city cohorts, citations, search controls, legacy destinations and internal links');
