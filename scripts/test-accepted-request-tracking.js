const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('marketing-consent-loader.js', 'utf8');
function setup(consent = 'granted', storageThrows = false) {
  const calls = [], tags = [], stored = new Map();
  const window = { location: {origin:'https://www.besthospice.com',pathname:'/search-results.html',search:'?contactEmail=private@example.com'}, crypto:{randomUUID:()=> 'random-ad-id'}, addEventListener(){}, gtag:(...args)=>calls.push(args) };
  const context = {window,localStorage:{getItem(){if(storageThrows)throw Error('blocked');return consent;}},sessionStorage:{getItem:k=>stored.get(k),setItem:(k,v)=>stored.set(k,v)},document:{createElement:()=>({}),head:{appendChild:t=>tags.push(t)}},Set,Date};
  vm.runInNewContext(source, context);
  return {window,calls,tags,setConsent(state){consent=state;}};
}
const valid={ok:true,mode:'initial',leadId:'internal-lead-id',notified:2};
const x=setup();
assert.equal(x.calls.filter(c=>c[0]==='event').length,0,'page load is not a conversion');
for(const result of [null,{}, {...valid,ok:false},{...valid,mode:'details'},{...valid,notified:0},{...valid,waitlisted:true},{...valid,deduplicated:true},{...valid,leadId:null}])assert.equal(x.window.trackBhhhAcceptedRequest(result),false);
assert.equal(x.window.trackBhhhAcceptedRequest(valid),true);
assert.equal(x.window.trackBhhhAcceptedRequest(valid),false,'repeat must not count');
const event=x.calls.find(c=>c[0]==='event');
assert.equal(event[2].transaction_id,'random-ad-id');
assert.equal(event[2].page_location,'https://www.besthospice.com/search-results.html');
assert.ok(!JSON.stringify(x.calls).includes('private@example.com'));
assert.ok(!JSON.stringify(x.calls).includes('internal-lead-id'));
assert.equal(x.tags.length,1,'no Meta script on results page');
for(const state of ['denied',null]) {const n=setup(state);assert.equal(n.tags.length,0);assert.equal(n.window.trackBhhhAcceptedRequest(valid),false);}
assert.equal(setup(null,true).window.trackBhhhAcceptedRequest(valid),false,'blocked storage fails closed');
for (const revoked of [false,true]) {
  const retry=setup(), timers=[], diagnostics=[];
  retry.window.setTimeout=fn=>timers.push(fn);
  retry.window.trackBhhhEvent=name=>diagnostics.push(name);
  retry.tags[0].onerror();
  assert.equal(timers.length,1);
  assert.ok(retry.window.trackBhhhAcceptedRequest(valid));
  if (revoked) retry.setConsent('denied');
  timers.shift()();
  assert.equal(retry.tags.length,revoked?1:2);
  if (!revoked) {
    assert.equal(retry.tags[0].src,retry.tags[1].src);
    retry.tags[1].onerror();
    assert.equal(diagnostics.filter(n=>n==='ads_tag_error').length,1);
  }
  assert.equal(timers.length,0);
  assert.equal(retry.calls.filter(c=>c[0]==='config').length,1);
  assert.equal(retry.calls.filter(c=>c[1]==='conversion').length,1);
  assert.equal(retry.window.trackBhhhAcceptedRequest(valid),false);
}
const html=fs.readFileSync('search-results.html','utf8');
assert.ok(!html.includes("gtag('event', 'conversion'"),'no unconditional conversion');
console.log('PASS: success-only conversion, duplicates, consent, blocked storage, sanitized payload and no Meta results tag');
