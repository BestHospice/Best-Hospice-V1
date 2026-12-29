'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { validZip, publicResults, registerFamilySearch } = require('../family-hospice-search');
const { readFileSync } = require('node:fs');
const sample = { name: 'Example Hospice', state:'MA', city:'Boston', zip:'02109', ccn:'012345',
  release:'2026-11-05', start:'2024-01-01', end_date:'2025-12-31', code:'RECOMMEND_TBV',
  value:0, suppressed:false, privateField:'test', phone:'test' };
test('only five digit strings, including leading zeros', () => {
  for (const v of [null, {}, [], '00000', '02108-1234',' 02108', '02108 ', 12345, '1234', '098７6', '02108\n']) assert.equal(validZip(v),false);
  assert.equal(validZip('02108'),true);
});
test('projects only public fields, honors suppression, keeps zero and different periods', () => {
  const { offices, periods } = publicResults([sample,{...sample, code:'SUMMARY_STAR_RATING', value:5, start:'2023-10-01',end_date:'2025-09-30'},
    {...sample, ccn:'000002', value:95,suppressed:true}, {...sample,ccn:'000003',code:'hidden',value:60}]);
  assert.deepEqual(offices[0], { name:sample.name, city:sample.city, state:sample.state, zip:sample.zip, ccn:sample.ccn, stars:5, recommend:0 });
  assert.equal(periods.stars.end,'2025-09-30');
  assert.equal(periods.recommend.end,'2025-12-31');
  assert.equal(offices.length,3);
  assert.equal(offices[1].recommend,null);
  assert.equal(offices[2].recommend,null);
});
test('no mismatched periods, invalid values, or fabricated results', () => {
  const r = publicResults([sample,{...sample,ccn:'000002',start:'2023-10-01'},
    {...sample,ccn:'000003',value:101}, {...sample,ccn:'000004',code:'SUMMARY_STAR_RATING',value:0}]);
  assert.ok(r.offices.every(o => o.recommend===null && o.stars===null));
  assert.deepEqual(publicResults([{release:sample.release,ccn:null}]).offices,[]);
  assert.throws(()=>publicResults([]));
});
test('public endpoint is read-only, rejects extra fields and distinguishes outages', async () => {
  let handler, calls=0;
  const app = {post(path,h){assert.equal(path,'/api/public/hospice-comparison'); handler=h;}};
  registerFamilySearch(app, {async $queryRaw(strings,zip){
    calls++;
    assert.equal(zip,'02108');
    assert.doesNotMatch(strings.join(''), /"Provider"|"Lead"|INSERT|UPDATE|DELETE/);
    if (calls===1) return [sample];
    throw new Error('database error');
  }});
  const res={set(k,v){assert.equal(v,'no-store');}, status(n){this.code=n;return this;},json(b){return b;}};
  for(const body of [undefined, {zip:12345}, {zip:'02108',contact:'test'}]){
    assert.equal((await handler({body},res)).error,'invalid_zip');
    assert.equal(res.code,400);
  }
  assert.equal(calls,0);
  assert.equal((await handler({body:{zip:'02108'}},res)).offices.length,1);
  assert.deepEqual(await handler({body:{zip:'02108'}},res), {error:'temporarily_unavailable'});
  assert.equal(res.code,503);
});
test('homepage navigation, public page and sitemap', () => {
  const read = name => readFileSync(require('node:path').join(__dirname,'..',name),'utf8');
  const home = read('index.html');
  for (const key of ['index','go']) assert.deepEqual([...home.matchAll(new RegExp('data-'+key+'="([0-9]+)"','g'))].map(m=>+m[1]),[0,1,2,3,4,5]);
  assert.equal((home.match(/href="compare-hospices.html"/g)||[]).length,2);
  assert.match(read('server.js'), /'\/compare-hospices.html',/);
  assert.match(read('sitemap.html'), /href="\/compare-hospices.html"/);
  const client=read('family-comparison.js');
  assert.doesNotMatch(client,/localStorage|sessionStorage|innerHTML|\/api\/(notify|provider|admin)/);
  assert.equal((client.match(/fetch\(/g)||[]).length,1);
});
test('care ZIP handoff preserves leading zeros and leaves other controls alone', () => {
  const vm = require('node:vm');
  const html=readFileSync(require('node:path').join(__dirname,'..','search.html'),'utf8');
  const start = html.indexOf('      const incomingZip');
  const code = html.slice(start,html.indexOf('    })();', start));
  for (const [hash,want] of [['#care-zip=02108','02108'],['#care-zip=1111',''],['#care-zip=12345&name=extra',''],['#search-form','']]) {
    const input = { value:'' };
    let cleared = false;
    const window = {location:{search:'',hash},history:{replaceState(a,b,c){assert.equal(c,'#search-form');cleared=true;}}};
    vm.runInNewContext(code,{window,URLSearchParams,document:{getElementById(id){assert.equal(id,'zip');return input;}}});
    assert.equal(input.value,want);assert.equal(cleared,Boolean(want));
  }
});

test('directory scores require a current unambiguous link and never include other service types',async()=>{
  const { directoryScores } = require('../family-hospice-search');
  const {sharedCertification} = require('../cms-shared-certifications');
  const member = '414310a3-2940-4b12-8aa5-db30ae8e383d';
  const {anchorProviderId,ccn} = sharedCertification(member,'cms_hospice');
  const offices=['direct','missing','ambiguous',member].map(id=>({id,careType:'hospice'}));
  offices.push({id:'home',careType:'home'},{id:'internal',careType:'hospice',internalRole:'cms_reference'}, {id:'other', careType:'unknown'});
  const links = [['direct',sample.ccn],['ambiguous','999999'],['ambiguous','111111'],[anchorProviderId,ccn]];
  const db = {
    providerExternalIdentity:{findMany:async({where})=>{
      assert.deepEqual(where.verifiedAt,{not:null});
      assert.equal(where.identifierType,'ccn');
      assert.equal(where.source,'cms_hospice');
      assert.deepEqual(where.providerId.in,['direct','missing','ambiguous',member,anchorProviderId]);
      return links.map(([providerId,externalId])=>({providerId,externalId}));
    }},
    async $queryRaw(sql,ids){
      assert.match(sql.join(''),/m\."releaseId" = rel.id/);
      return ids.map(code=>({...sample,ccn:code,suppressed:code===ccn}));
    }
  };
  const scores=await directoryScores(db,offices);
  assert.deepEqual([...scores.keys()],['direct',member]);
  assert.equal(scores.get('direct').recommend,0);
  assert.equal(scores.get(member).recommend,null);
  assert.equal(scores.get('direct').privateField,undefined);
  links.push([member,'222222']);
  assert.equal((await directoryScores(db,offices)).has(member),false);
  links.pop();
  links.pop();
  assert.equal((await directoryScores(db,offices)).has(member),false);
  db.$queryRaw=async()=>[];
  assert.equal((await directoryScores(db,offices)).size,0);
});
