// Run the form's real listeners without a browser, contact data or live requests.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const helpers = require('../care-contact');
const source = fs.readFileSync('care-options.js', 'utf8');
const node = fields => ({
  ...fields, listeners:{}, addEventListener(key, listener) { this.listeners[key] = listener; },
  fire(key, data) { return this.listeners[key](data); },
  querySelector(selector) { return this.nodes[selector]; },
  replaceChildren(...items) { this.items = items; }
});
const button = node(), message = node(), list = node();
const details = node({nodes:{summary:node()}});
const panel = node({hidden:true,nodes:{button,'[data-summary]':message,details,ul:list}});
const zip = node({value:'85004',reportValidity:()=>true});
const consent = node({checked:true});
const submit = node({firstChild:{nodeValue:'Request a free callback '}});
const form = node({dataset:{},elements:{zip,consent},nodes:{'.scope-preview':panel,'button[type="submit"]':submit},appendChild(input){this.preview=input;}});
const scope = node({value:'any',form});
const document = node({nodes:{'select[name="careScope"]':scope},createElement:()=>node()});
const window = node({AbortController,fetch:true});
const location = {pathname:'/search.html',search:'?care=hospice'};
const locations = [
  {id:'a',name:'Example A',careType:'home'},
  {id:'b',name:'Example B',careType:'hospice-care'}
];
let complete;
const fetch = async (url, options) => {
  assert.equal(url,'/api/search/coverage-preview');
  assert.deepEqual(JSON.parse(options.body),{zip:zip.value,locations:true});
  return new Promise(resolve=>{complete=()=>resolve({ok:true,json:async()=>({total:2,locations})});});
};
const submitBlocked = () => {
  let prevented = false;
  document.fire('submit',{target:form,preventDefault(){prevented=true;},stopImmediatePropagation(){}});
  return prevented;
};
(async()=>{
  vm.runInNewContext(source,{...helpers,window,document,fetch,location,URLSearchParams,AbortController,setTimeout,clearTimeout});
  assert.equal(scope.value,'hospice');
  assert.equal(panel.hidden,false);
  const pending = button.fire('click');
  assert.equal(submitBlocked(),true);
  complete(); await pending;
  assert.equal(form.preview.disabled,false);
  assert.equal(form.preview.value,'b');
  assert.equal(consent.checked,false);
  assert.deepEqual(list.items.map(item=>item.textContent),['Example B · Hospice Care']);
  for(const [choice,expected] of [['any','a,b'],['home','a'],['palliative','']]){
    consent.checked=true; scope.value=choice; scope.fire('change');
    assert.equal(form.preview.value,expected);
    assert.equal(form.preview.disabled,false);
    assert.equal(consent.checked,false);
    assert.equal(details.hidden,!expected);
    assert.equal(submit.firstChild.nodeValue,'Request a free callback ');
  }
  consent.checked=true;
  zip.value='85001';
  assert.equal(submitBlocked(),true);
  assert.equal(consent.checked,false);
  assert.equal(form.preview.disabled,true);
  assert.equal(button.hidden,false);
  const slow = button.fire('click');
  zip.value='85004';zip.fire('input');complete();await slow;
  assert.equal(form.preview.disabled,true);
  assert.equal(list.items.length,0);
  scope.value='hospice';
  form.fire('coverage-preview',{detail:{total:2,locations}});
  assert.equal(form.preview.value,'b');
  assert.equal(button.hidden,true);
  window.fire('pageshow',{persisted:true});
  assert.equal(form.preview.disabled,true);
  assert.equal(button.hidden,false);
  assert.equal(helpers.matchesCareScope(locations[0],'unexpected'),false);
  assert.equal(helpers.matchesCareScope({careType:'palliative-care'},'palliative'),true);
  console.log('PASS: ZIP-only preview, selection changes, pending and stale lookups, history and consent reset');

  // Reuse the form with the inline Phoenix status enabled. Control each lookup
  // independently so an old request can finish after a more recent one.
  const status = form.nodes['#zip-status'] = node({textContent:''});
  const events = [], pendingChecks = [];
  window.trackBhhhEvent = name => events.push(name);
  zip.value = '';
  const fetchCount = async (url, options) => {
    assert.equal(url,'/api/search/coverage-preview');
    assert.deepEqual(JSON.parse(options.body),{zip:zip.value,locations:true});
    return new Promise(resolve => pendingChecks.push(resolve));
  };
  let timer;
  vm.runInNewContext(source,{...helpers,window,document,fetch:fetchCount,
    location:{pathname:'/hospice-care/phoenix-az',search:''},URLSearchParams,AbortController,
    setTimeout:fn=>(timer=fn), clearTimeout:fn=>{if(fn===timer)timer=null;}});
  const edit = value => {zip.value=value;zip.fire('input');};
  const flush = () => new Promise(resolve=>setImmediate(resolve));
  const response = rows=>({ok:true,json:async()=>({total:rows.length,locations:rows})});
  edit('8500');
  assert.ok(!timer);
  edit('85004');timer();
  assert.equal(submitBlocked(),false);
  edit('85001');timer();
  consent.checked=true;
  pendingChecks[1](response(locations));await flush();
  assert.equal(status.textContent,'1 hospice location matches');
  assert.equal(form.preview.value,'b');
  assert.equal(consent.checked,true);
  assert.equal(details.hidden,true);
  assert.equal(message.textContent,'');
  pendingChecks[0](response([]));await flush();
  assert.equal(status.textContent,'1 hospice location matches');
  scope.value='any';scope.fire('change');
  assert.equal(status.textContent,'2 locations match');
  assert.equal(consent.checked,false);
  button.fire('click');
  assert.equal(details.open,true);
  assert.equal(pendingChecks.length,2);
  edit('85002');timer();pendingChecks[2](response([]));await flush();
  assert.equal(status.textContent,'');
  assert.equal(form.preview.disabled,false);
  assert.equal(form.preview.value,'');
  assert.equal(submitBlocked(),false);
  button.fire('click');
  assert.doesNotMatch(message.textContent,/no (match|locations|providers)/i);
  assert.equal(submit.firstChild.nodeValue,'Request a free callback ');
  edit('85003');timer();pendingChecks[3]({ok:false});await flush();
  assert.match(status.textContent,/when you submit/);
  assert.equal(form.preview.disabled,true);
  assert.equal(submitBlocked(),false);
  assert.deepEqual(events,['care_zip_check','care_zip_check','care_zip_result',
    'care_zip_check','care_zip_empty','care_zip_check','care_zip_error']);
  console.log('PASS: single-page ZIP check, nonblocking submit, stale response, scope, no matches and fallback');
})().catch(error=>{console.error(error);process.exitCode=1;});
