// Execute the real browser flow offline. No database, ad calls or provider messages.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const fake = {id:'fake',email:'none@example.invalid',lat:33,lon:-112,name:'Test',careType:'hospice'};
const home = {...fake,id:'home',careType:'home-care',name:'Synthetic home'};
const code = fs.readFileSync('search-results.js', 'utf8');
const page = fs.readFileSync('search-results.html', 'utf8');
assert.doesNotMatch(page,/leaflet\.(js|css)|id="flow-skip"/);
const matched = {ok:true,mode:'initial',leadId:'test',queued:true,notified:1};
async function simulate(result, mapMode='blocked', withProvider=true, query='', rows=withProvider?[fake]:[], expectedIds=['fake']) {
  const els={}, actions=[], events=[];
  const element = () => {
    const classes = new Set(['hidden']);
    return {style:{}, textContent:'', children:[],
      classList:{add:k=>classes.add(k),remove:k=>classes.delete(k),contains:k=>classes.has(k)},
      addEventListener(){},scrollIntoView(){},cloneNode(){return element()},
      appendChild(el){this.children.push(el)},querySelector:()=>column,querySelectorAll(){return this.children}};
  };
  const column=element();
  const document={querySelector:()=>null,getElementById:id=>els[id] ||= element(),createElement:element,
    head:{appendChild(el){actions.push('map');if(mapMode==='blocked') el.onerror();else if(mapMode==='ok') el.onload()}}};
  const window={addEventListener(){},trackBhhhEvent:n=>events.push(n),trackBhhhAcceptedRequest:()=>events.push('conversion')};
  const map={setView(){return this},invalidateSize(){}};
  const L={map:()=>map,tileLayer:()=>({addTo(){}}),marker:()=>({addTo(){return this},bindPopup(){events.push('marker')}})};
  const fetch=async (path,opts)=>{
    if(path==='/api/notify') assert.deepEqual(JSON.parse(opts.body).providers.map(p=>p.id),expectedIds);
    actions.push(path);
    const mocks={'/api/config/turnstile':{},'/api/geocode?zip=85001':{label:'Phoenix',lat:33,lon:-112},
      '/api/search/providers':rows,
      '/api/notify':result, '/api/waitlist/notify':{ok:true}};
    assert.ok(Object.hasOwn(mocks,path));
    return {ok:!!mocks[path],json:async()=>mocks[path]};
  };
  await vm.runInNewContext(code,{...require('../care-contact'),window,document,fetch,L,AbortController,console:{error(){}},
    setTimeout(){},clearTimeout(){},requestAnimationFrame:fn=>fn(),
    careRequestParams:new URLSearchParams('zip=85001&timeline=Within+a+month&contactPhone=6025550100&consent=on'+query)});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(actions.filter(a=>a==='/api/notify').length,withProvider?1:0);
  const accepted = result===matched && withProvider;
  assert.equal(events.includes('conversion'),accepted);
  assert.equal(events.includes('care_matched'),accepted);
  assert.equal(actions.includes('map'),accepted);
  if (accepted) {
    assert.ok(actions.indexOf('map')>actions.indexOf('/api/notify'));
    assert.equal(els.results.children.length,1);
    assert.equal(events.includes('marker'),mapMode==='ok');
    assert.match(els['lead-confirmation'].textContent,/received/);
    assert.equal(column.hidden,mapMode!=='ok');
  } else if (!withProvider || result?.waitlisted) {
    assert.ok(events.includes('coverage_saved'));
    assert.equal(actions.includes('/api/waitlist/notify'),!withProvider);
  } else if (!result?.deduplicated) assert.ok(events.includes('care_request_error'));
}
(async()=>{
  for(const mode of ['blocked','pending','ok']) await simulate(matched,mode);
  for(const result of [null,{ok:false},{ok:true},{ok:true,notified:1},{ok:true,deduplicated:true},{ok:true,waitlisted:true,notified:0}]) await simulate(result);
  await simulate(null,'blocked',false);
  await simulate(matched,'blocked',true,'&careScope=hospice',[home,fake]);
  await simulate(matched,'blocked',true,'&careScope=any&previewIds=home',[home,fake],['home']);
  await simulate(null,'blocked',false,'&careScope=hospice',[home]);
  await simulate(null,'blocked',false,'&careScope=hospice&previewIds=',[fake]);
  console.log('PASS: map loaded, blocked and stalled, confirmed matches, duplicates, invalid responses and coverage requests');
})().catch(e=>{console.error(e);process.exitCode=1});
