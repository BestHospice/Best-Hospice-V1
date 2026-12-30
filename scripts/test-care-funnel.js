const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const read = file => fs.readFileSync(file, 'utf8');
// A mismatched section heading also strands all subsequent dashboard panels.
const admin = read('admin-main.html');
const nav = admin.slice(admin.indexOf('const PANELS = ['), admin.indexOf('const blocks = Array.from(dash.children)'));
const anchors = [...nav.matchAll(/start: '([^']+)'/g)].map(m=>m[1]);
assert.ok(anchors.includes('Weekly Funnel'));
let previous = admin.indexOf('id="dashboard"');
for (const heading of anchors) {
  const pos = admin.indexOf('<h2>' + heading, previous);
  assert.ok(pos > previous, 'Missing or out-of-order admin panel: ' + heading);
  previous = pos;
}
const server = read('server.js');
const form = {};
let visibility;
const events = [];
const handlers = {};
const storage = new Map();
const store = { getItem:key=>storage.get(key), setItem:(key,value)=>storage.set(key,value) };
store.setItem('bhhh_cookie_consent_v1', 'granted');
const location = {origin:'https://www.besthospice.com',pathname:'/search.html',search:'?gclid=sample_123&zip=85268&contactEmail=hidden%40example.com'};
const calls = [];
const window = {location,crypto:require('node:crypto').webcrypto,addEventListener(){},gtag:(...args)=>calls.push(args),fbq(){}};
const document = { title:'Find care',referrer:'',addEventListener:(event,fn)=>handlers[event]=fn,
  querySelector:()=>({id:'search-form',hasAttribute:()=>true,querySelector:()=>({}),addEventListener:(event,fn)=>form[event]=fn}),
  createElement:()=>({}),head:{appendChild(){}} };
const context = {window,location,document,crypto:window.crypto,URL,URLSearchParams,localStorage:store,sessionStorage:store,
  navigator:{},fetch:(url,opts)=>{events.push(JSON.parse(opts.body));return Promise.resolve();}};
window.IntersectionObserver = class {
  constructor(fn){visibility=fn;}
  observe(){}
  disconnect(){}
};
vm.runInNewContext(read('analytics-tracker.js'),context);
visibility([{isIntersecting:false,intersectionRatio:0}]);
assert.ok(!events.some(x=>x.eventType==='care_form_view'));
visibility([{isIntersecting:true,intersectionRatio:1}]);
visibility([{isIntersecting:true,intersectionRatio:1}]);
assert.equal(events.find(x=>x.eventType==='care_form_view').eventValue,'city');
form.invalid();form.invalid();
assert.equal(events.filter(x=>x.eventType==='care_form_invalid').length,1);
vm.runInNewContext(read('marketing-consent-loader.js'),context);
const config = calls.find(x=>x[0]==='config')[2];
assert.equal(config.page_location,'https://www.besthospice.com/search.html?gclid=sample_123');
form.input();form.change();form.submit();
handlers.click({target:{closest:()=>({matches:()=>true})}});
const accepted={ok:true,mode:'initial',notified:2,leadId:'synthetic-lead',queued:true};
assert.ok(window.trackBhhhAcceptedRequest(accepted));
calls.find(x=>x[0]==='event')[2].event_callback();
assert.equal(window.trackBhhhAcceptedRequest(accepted),false);
for(const name of ['google_ad_arrival','care_form_view','care_form_start','form_submit_initial','care_call_tap','ads_tag_queued','ads_tag_callback']){
  assert.equal(events.filter(x=>x.eventType===name).length,1,name);
  assert.ok(server.includes("'"+name+"'"));
}
assert.doesNotMatch(JSON.stringify(events),/sample_123|85268|hidden|synthetic-lead/);
assert.equal(calls.filter(x=>x[1]==='conversion').length,1);
const html=read('search-results.html');
const bootstrap=html.match(/<script>([\s\S]*?)<\/script>/)[1];
for(const hash of [true,false]){
  const fields='contactPhone=%2B1+205+555+0100&contactEmail=&zip=85268&timeline=This+week';
  let replaced;
  const d={location:{hash:hash?'#request='+fields:'',search:hash?'':'?'+fields,pathname:'/search-results.html'},URLSearchParams,
    history:{replaceState:(a,b,path)=>{replaced=path;}}};
  const p=vm.runInNewContext(bootstrap+'; careRequestParams',d);
  assert.equal(p.get('contactPhone'),'+1 205 555 0100');
  assert.equal(p.get('zip'),'85268');
  assert.equal(replaced,'/search-results.html');
}
console.log('PASS: visit, form, call, consented click ID, conversion diagnostics and private results handoff');

async function checkDatabase() {
  const url = process.env.TEST_DATABASE_URL;
  if (!url) return;
  const u = new URL(url);
  assert.equal(u.hostname, '127.0.0.1');
  assert.equal(u.pathname, '/bh_referral_flow_test_20261208');
  const {PrismaClient} = require('@prisma/client');
  const prisma=new PrismaClient({datasources:{db:{url}}});
  try {
    await prisma.$transaction(async tx=>{
      const ts=new Date('2026-12-22T14:00:00Z');
      const noop=async()=>{};
      let route;
      const start=server.indexOf("app.get('/api/admin/funnel-stats'");
      const counter = server.slice(server.indexOf('const adLandingPaths'),server.indexOf('app.use(countAdDocument)'));
      const scope = {
        app:{get:(_,fn)=>route=fn},hasAdminAccess:()=>true,prisma:tx,console,
        ensureWebsiteEventsTable:noop,ensureLeadAdminStatusColumns:noop,ensureLeadAttributionColumns:noop
      };
      vm.runInNewContext(counter + server.slice(start,server.indexOf('\n});',start)+4),scope);
      await scope.ensureLandingTable();
      const page = '/hospice-care/tucson-az';
      await Promise.all([scope.recordAdLanding(page),scope.recordAdLanding(page)]);
      const totals = await tx.$queryRaw`SELECT responses FROM ad_landing_totals WHERE page=${page}`;
      assert.equal(totals[0].responses,2);
      await tx.$executeRaw`UPDATE ad_landing_totals SET day='2026-12-22' WHERE page=${page}`;
      for (const [eventType,eventValue] of [['care_field_edit','phone'],['care_field_edit','phone'],['care_field_error','phone'],['care_field_error','timing']]) {
        await tx.websiteEvent.create({data:{id:require('node:crypto').randomUUID(),viewerId:'ad',sessionId:'ad',eventType,eventValue,path:page,createdAt:new Date('2026-12-23T04:59:59Z')}});
      }
      for (const [id,names] of [['ad',['google_ad_arrival','care_pilot_view','care_callback_start','care_form_view','care_form_invalid','care_form_invalid','care_form_start','care_form_start','form_submit_initial','care_matched','ads_tag_queued','ads_tag_callback']],['organic',['care_form_view','care_form_start','care_call_tap']],['ad2',['google_ad_arrival','care_form_view']],['ad3',['google_ad_arrival','page_view']]]) {
        for(const eventType of names)await tx.websiteEvent.create({data:{id:require('node:crypto').randomUUID(),viewerId:id,sessionId:id,eventType,eventValue:eventType==='care_form_view'?(id==='ad'?'city':'standalone'):null,path:id==='ad'?'/hospice-care/tucson-az':'/search.html',createdAt:ts}});
      }
      for(const eventType of ['care_form_view','care_pilot_view','care_zip_check','care_zip_check','care_zip_result','care_zip_empty','care_zip_error']){
        await tx.websiteEvent.create({data:{id:require('node:crypto').randomUUID(),viewerId:'phx',sessionId:'phx',eventType,
          eventValue:eventType==='care_form_view'?'city':null,path:'/hospice-care/phoenix-az/',createdAt:ts}});
      }
      const lead=await tx.lead.create({data:{zip:'85268',submittedBy:'Self',lastChannel:'google_paid',createdAt:ts}});
      for (const providerId of ['one','two']) await tx.notificationJob.create({data:{leadId:lead.id,providerId,runAt:ts,payload:{notificationType:'initial'}}});
      let result;
      await route({query:{from:'2026-12-22',to:'2026-12-22'}},{json:r=>{result=r},status:()=>{throw Error('Route failed')}});
      const week=result.weeks[0];
      assert.equal(result.adLandings[0].responses,2);
      assert.equal(week.google.phoneEdits,1);
      assert.equal(week.google.phoneErrors,1);
      assert.equal(week.google.timingErrors,1);
      assert.equal(week.google.areaErrors,0);
      assert.equal(week.google.noView,1);
      assert.equal(week.google.viewOnly,1);
      assert.equal(week.google.withResult,1);
      assert.equal(week.google.noResult,0);
      for (const group of [week,week.google]) assert.equal(group.noView + group.viewOnly + group.noSubmit + group.noResult + group.withResult,group.sessions);
      assert.equal(week.pilots.tucson.google.callbackStarts,1);
      assert.equal(week.pilots.tucson.google.matched,1);
      for(const k of ['formViews','zipChecks','zipResults','zipEmpty','zipErrors'])assert.equal(week.pilots.phoenix[k],1,k);
      assert.equal(week.pilots.phoenix.formSubmits,0);
      assert.equal(week.pilots.phoenix.google.formViews,undefined);
      assert.equal(week.formStarts,2);assert.equal(week.formSubmits,1);assert.equal(week.noSubmit,1);
      assert.equal(week.accepted,1);assert.equal(week.paidAccepted,1);assert.equal(week.google.sessions,3);
      assert.equal(week.google.formViews,2);
      assert.equal(week.forms.city.google.validationIssues,1);
      assert.equal(week.forms.city.formSubmits,1);
      assert.equal(week.forms.standalone.formViews,2);
      assert.equal(week.forms.standalone.google.formViews,1);
      assert.equal(week.google.noSubmit,0);assert.equal(week.google.callbacks,1);assert.equal(week.google.calls,0);
      console.log('PASS: PostgreSQL weekly session counts, source separation and one request for two provider jobs');
      throw new Error('ROLLBACK_SYNTHETIC');
    }).catch(err=>{if(err.message!=='ROLLBACK_SYNTHETIC')throw err;});
  } finally {await prisma.$disconnect();}
}
checkDatabase().catch(e=>{console.error(e);process.exitCode=1;});

// Check the actual admin filter and session-rate rendering for both form types.
{
  const elements = {};
  const careSource = {value:'all', addEventListener(){}};
  const cells = {formViews:4,formStarts:2,validationIssues:1,formSubmits:1,matched:1,coverage:0,errors:0};
  const weeks = [{weekStart:'2026-12-21',pilots:{
    phoenix:{...cells,zipChecks:3},tucson:{...cells,google:{...cells,formViews:2,tagged:1,callbacks:1,tagErrors:0}}
  },forms:{
    city:{...cells,google:{...cells,formViews:2}}, standalone:{...cells,google:{}}
  }}];
  const section = admin.slice(admin.indexOf('let funnelWeeks ='),admin.indexOf('function renderAdmitRates('));
  const ui = {careSource, funnelBody:{}, fmtNum:String, weeks,
    document:{getElementById:id=>elements[id] ||= {}}};
  vm.runInNewContext(section+'; renderFunnel(weeks)',ui);
  const placements = elements['care-placements'];
  assert.match(placements.innerHTML,/City page.*25\.0%.*Standalone/);
  const pilot = elements['care-pilots'];
  assert.match(pilot.innerHTML,/Phoenix.*25\.0%.*Tucson.*N\/A/);
  careSource.value='google';
  ui.renderFunnel(weeks);
  assert.match(placements.innerHTML,/City page.*50\.0%/);
  assert.doesNotMatch(placements.innerHTML,/Standalone/);
  assert.doesNotMatch(pilot.innerHTML,/Phoenix/);
  assert.match(pilot.innerHTML,/Tucson.*50\.0%/);
  assert.equal((pilot.innerHTML.match(/<td>/g)||[]).length,15);
  assert.ok(pilot.innerHTML.endsWith('<td>1</td><td>1</td><td>0</td></tr>'));
  ui.renderFunnel([{weekStart:'2026-12-14'}]);
  assert.match(placements.innerHTML,/No measured form views/);
  ui.renderFunnel([{weekStart:'2026-12-28',organicAccepted:2,phoneEdits:4,google:{phoneEdits:2,phoneErrors:1,noView:3,viewOnly:2,noSubmit:1}}]);
  assert.match(elements['care-fields'].innerHTML,/Phone<\/td><td>2<\/td><td>1/);
  assert.match(elements['care-stops'].innerHTML,/2026-12-28<\/td><td>3<\/td><td>2<\/td><td>1/);
  assert.match(ui.funnelBody.innerHTML,/<td>2<\/td>/);
  const cellsOut = [];
  elements['ad-response-rows'] = {replaceChildren:()=>{cellsOut.length=0;},insertRow:()=>({
    insertCell:()=>{const cell={};cellsOut.push(cell);return cell;}
  })};
  ui.renderAdResponses([{day:'2026-12-30',page:'/hospice-care/fountain-hills-az',responses:4}]);
  assert.deepEqual(cellsOut.map(c=>c.textContent),['2026-12-30','fountain hills','4']);
  ui.renderAdResponses(null);
  assert.equal(cellsOut.length,0);
  assert.match(elements['ad-response-total'].textContent,/unavailable/);
}
{
  let sent = false;
  vm.runInNewContext(read('analytics-tracker.js'),{
    window:{location,addEventListener(){}}, location, URLSearchParams,
    localStorage:{getItem:()=> 'denied'}, fetch(){sent = true;}
  });
  assert.equal(sent,false);
}
console.log('PASS: admin form comparison, paid traffic filter, pre-launch weeks and declined consent');

// A ZIP lookup alone is never a callback start or a submitted request.
for(const city of ['phoenix','tucson']){
  const listeners = {};
  const tracked = [];
  const page = {...location,pathname:'/hospice-care/'+city+'-az',search:''};
  const win = {location:page,crypto:window.crypto,IntersectionObserver:window.IntersectionObserver,addEventListener(){}};
  const doc = {...document,querySelector:()=>({id:'search-form',hasAttribute:()=>true,querySelector:()=>({}),
    addEventListener:(key,fn)=>(listeners[key]??=[]).push(fn)})};
  vm.runInNewContext(read('analytics-tracker.js'),{...context,document:doc,window:win,location:page,
    fetch:(_,opts)=>{tracked.push(JSON.parse(opts.body));return Promise.resolve();}});
  const count = type=>tracked.filter(x=>x.eventType===type).length;
  const edit = (name,value)=>listeners.input.forEach(fn=>fn({target:{name,value}}));
  edit('zip','85004');
  if(city==='phoenix') win.trackBhhhEvent('care_zip_check');
  assert.equal(count('care_pilot_view'),1);
  assert.equal(count('care_callback_start'),0);
  assert.equal(count('form_submit_initial'),0);
  edit('contactPhone','2025550151');
  edit('contactPhone','2025550151');
  edit('timeline','test-timing');
  edit('unrecognized','not-an-event');
  for (const name of ['contactPhone','contactPhone','consent']) listeners.invalid.forEach(fn=>fn({target:{name}}));
  assert.deepEqual(tracked.filter(x=>x.eventType==='care_field_edit').map(x=>x.eventValue),['area','phone','timing']);
  assert.deepEqual(tracked.filter(x=>x.eventType==='care_field_error').map(x=>x.eventValue),['phone','permission']);
  assert.doesNotMatch(JSON.stringify(tracked),/not-an-event|unrecognized/);
  assert.equal(count('care_callback_start'),1);
  assert.doesNotMatch(JSON.stringify(tracked),/85004|2025550151|test-timing/);
}
console.log('PASS: city form steps are distinct and contain no field values');
{
  const calls = [];
  const counter = server.slice(server.indexOf('const adLandingPaths'),server.indexOf('app.use(countAdDocument)'));
  const scope = {};
  vm.runInNewContext(counter,scope);
  scope.recordAdLanding = async (...args) => { calls.push(args); };
  const run = (extra={},statusCode=200,mime='text/html') => {
    let next=0;
    scope.countAdDocument({method:'GET',headers:{},path:'/search.html',query:{gclid:'hidden'},...extra},
      {statusCode,getHeader:()=>mime,once:(name,fn)=>{assert.equal(name,'finish');fn();}},()=>next++);
    assert.equal(next,1);
  };
  for(const extra of [{method:'HEAD'},{query:{}},{headers:{purpose:'prefetch'}},{headers:{'user-agent':'Googlebot'}},
    {headers:{'sec-fetch-dest':'iframe'}},{path:'/admin-main.html'},{query:{gclid:'hidden',noanalytics:'1'}}]) run(extra);
  run({},302);run({},500);run({},200,'application/json');
  run();run({query:{utm_source:'google',utm_medium:'cpc'},path:'/hospice-care/tucson-az/'});
  assert.deepEqual(calls,[['/search.html'],['/hospice-care/tucson-az']]);
  console.log('PASS: response counter accepts only page labels and ignores bots, prefetches, failures and non-ad traffic');
}
