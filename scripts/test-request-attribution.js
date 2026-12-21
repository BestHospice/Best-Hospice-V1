// No outbound transport. Use a dedicated disposable local DB for route checks.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const read = file => fs.readFileSync(require('node:path').join(__dirname, '..', file), 'utf8');
const server = read('server.js');
const admin = read('admin-main.html');
const mainScript = admin.match(/<script>([\s\S]*?)<\/script>/)[1];
new vm.Script(mainScript);

function store() {
  const map = new Map();
  return { getItem:k=>map.get(k) ?? null, setItem:(k,v)=>map.set(k,v), removeItem:k=>map.delete(k) };
}
const local = store();
function visit(pathname, search, referrer, sessionStorage = store(), localStorage = local) {
  const handlers = {};
  const window = { localStorage, sessionStorage, location:{pathname,search}, addEventListener:(k,v)=>handlers[k]=v };
  vm.runInNewContext(read('attribution.js'), { window, document:{referrer}, URL, URLSearchParams, Date });
  return { get:window.bhAttribution, consent:handlers['bhhh:consent'] };
}
const key = 'bhhh_cookie_consent_v1';
const tab = store();
const page = visit('/hospice-care/payson-az','?zip=85541&contactEmail=hidden','https://www.google.com/search?q=private',tab);
assert.equal(page.get(),null);
local.setItem(key,'granted');
page.consent();
const organic = visit('/search-results.html','?contactPhone=hidden','https://www.besthospice.com/search.html',tab).get();
assert.equal(organic.first.referrer, 'https://www.google.com');
assert.equal(organic.last.landingPage, '/hospice-care/payson-az');
assert.doesNotMatch(JSON.stringify(organic), /hidden|private|85541/);
assert.equal(visit('/search.html','','https://www.besthospice.com/').get(),null);
const paid = visit('/hospice-care/yuma-az','?gclid=sample','https://www.google.com/').get();
assert.equal(paid.last.gclid,'sample');
const direct = visit('/','', '').get();
assert.equal(direct.last.gclid,null);
assert.equal(direct.first.landingPage, '/hospice-care/payson-az');
const braid = visit('/','?wbraid=sample','https://www.google.com/').get();
assert.equal(braid.last.medium,'cpc');
assert.doesNotMatch(JSON.stringify(braid), /sample/);
local.setItem(key,'denied');
assert.equal(page.get(),null);
assert.equal(visit('/','?gclid=sample','').get(),null);
assert.equal(visit('/','','',store(),{getItem(){throw Error('blocked');}}).get(),null);

const helpers = server.slice(server.indexOf('const SEARCH_ENGINE_HOSTS'),server.indexOf('async function ensureLeadAdminStatusColumns'));
const classify = vm.runInNewContext(helpers+'; coverageAttribution', {URL});
assert.equal(classify(direct).lastChannel,'direct');
assert.equal(classify(braid).lastChannel,'google_paid');
assert.equal(classify(organic).firstChannel,'google_organic');
assert.equal(classify(paid).lastChannel,'google_paid');
assert.equal(classify(null).firstChannel,undefined);
assert.equal(classify({first:{landingPage:'/search.html?a=b#client'},last:paid.last}).firstLandingPage,'/search.html');
assert.deepEqual(Object.keys(classify(paid)).sort(),['firstChannel','firstLandingPage','lastChannel']);
console.log('PASS: source continuity, direct return, Google click types, consent and URL minimization');

async function render(data) {
  const elements = {};
  function getElementById(id) {
    assert.ok(admin.includes('id="'+id+'"'));
    return elements[id] ||= {
      rows:[], replaceChildren(){ this.rows=[]; },
      insertRow(){ const cells=[];this.rows.push(cells);return {insertCell(){const cell={};cells.push(cell);return cell;}}; }
    };
  }
  const code = admin.slice(admin.indexOf('const CHANNEL_LABELS'),admin.indexOf('async function loadFunnelStats'));
  const load = vm.runInNewContext(code+'; loadAttribution',{
    document:{getElementById},fmtNum:String,URLSearchParams,console,
    fetch:async()=>({ok:true,json:async()=>data})
  });
  await load('2026-01-01','2026-12-31');
  return elements;
}

async function test() {
  const rows = [{channel:'unattributed',leads:207},{channel:'google_paid',leads:19},{channel:'direct',leads:10},{channel:'other_organic',leads:2}];
  const view = await render({totals:{leads:238,attributed:31,preAttribution:207},byFirstTouch:rows,byLastTouch:rows,coverage:[],landingPages:[],campaigns:[]});
  assert.equal(view['attr-first-body'].rows[0][2].textContent,'87.0%');
  assert.equal(view['attr-last-body'].rows[3][2].textContent,'0.8%');
  console.log('PASS: historical percentages use all 238 leads');
  const url=process.env.TEST_DATABASE_URL;
  if (!url) return;
  const parsed = new URL(url);
  assert.equal(parsed.hostname,'127.0.0.1');
  assert.equal(parsed.pathname,'/bh_referral_flow_test_20261208');
  const { PrismaClient } = require('@prisma/client');
  const db = new PrismaClient({datasources:{db:{url}}});
  const rollback = new Error('End synthetic transaction');
  try {
    await db.$transaction(async prisma => {
      const routes = {};
      const noop = async()=>{};
      const register = (path,...handlers)=>{routes[path]=handlers.at(-1);};
      const ctx = {app:{post:register,get:register}, console,URL,prisma,uuid:crypto.randomUUID,
        ...require('../care-contact'),...require('../consumer-lead-eligibility'),
        EMAIL_ENABLED:true,sendGenericEmail:noop,rateLimit:noop,hasAdminAccess:()=>true,
        ensureWaitlistTable:noop,ensureJobLeadTable:noop,ensureProviderStripeColumns:noop,
        ensureLeadAttributionColumns:noop,resolveConsumerLocation:async zip=>({zip,lat:21.3,lon:-157.85}),
        logAdminAction:noop,hashIp:()=>'',toSubmittedBy:()=>'Self',buildClientName:()=>'',relationshipLabel:()=>'Self',
        uniqueEmails:xs=>xs.filter(Boolean),PLAN_NOTIFY_DELAY_MS:0,LEAD_STATUS_NUDGE_ENABLED:false};
      vm.createContext(ctx);
      vm.runInContext(helpers,ctx);
      const report='/api/admin/main/attribution';
      for(const path of ['/api/notify','/api/waitlist/notify',report]){
        const start=server.indexOf("app."+(path===report?'get':'post')+"('"+path+"'");
        assert.ok(start>0);
        vm.runInContext(server.slice(start,server.indexOf('\n});',start)+4),ctx);
      }
      async function call(path,body,query={}) {
        let result;
        await routes[path]({body,query,headers:{},ip:'127.0.0.1'},{
          status:n=>{throw Error(path+' returned '+n);},json:data=>{result=data;}
        });
        assert.ok(result.ok);
        return result;
      }
      const zip='96813', answers={timeline:'Synthetic',contactPhone:'2055550123'};
      const now=new Date().toISOString().slice(0,10);
      const query={from:now,to:now};
      const before=await call(report,{},query);
      await call('/api/waitlist/notify',{zip,...answers,attribution:organic});
      await call('/api/waitlist/notify',{zip,...answers,attribution:null});
      const absent=await call('/api/notify',{zip,answers,providers:[{id:'does-not-exist'}],attribution:paid});
      assert.ok(absent.waitlisted && absent.notified===0);
      const provider=await prisma.provider.create({data:{id:crypto.randomUUID(),name:'Synthetic',email:'test@example.invalid',address:'Synthetic',city:'Test',state:'HI',zip,lat:21.3,lon:-157.85,serviceRadiusKm:20,billingMode:'free',receiveClientLeads:true}});
      const matched=await call('/api/notify',{zip,answers,providers:[{id:provider.id}],attribution:paid});
      assert.equal(matched.notified,1);
      const lead=await prisma.lead.findUnique({where:{id:matched.leadId}});
      assert.equal(lead.firstChannel,'google_organic');
      assert.equal(lead.lastChannel,'google_paid');
      const after=await call(report,{},query);
      assert.equal(after.totals.leads-before.totals.leads,1);
      const count = x=>x.coverage.reduce((n,r)=>n+r.requests,0);
      assert.equal(count(after)-count(before),3);
      assert.ok(after.coverage.some(r=>r.first_channel==='google_organic' && r.last_channel==='google_paid'));
      assert.ok(after.coverage.some(r=>r.first_channel==='unattributed'));
      assert.doesNotMatch(JSON.stringify(after.coverage),/96813|2055550123|sample|private|hidden/);
      const rendered=await render(after);
      assert.equal(rendered['attr-coverage-body'].rows.length,after.coverage.length);
      assert.match(rendered['attr-stats'].innerHTML,/Unmatched from organic search/);
      assert.equal(count(await call(report,{}, {from:'2001-01-01',to:'2001-01-01'})),0);
      console.log('PASS: PostgreSQL matched request, both coverage paths, unavailable source, isolated rollups and admin display');
      throw rollback;
    });
  } catch(error) { if(error!==rollback)throw error; } finally {await db.$disconnect();}
}
test().catch(error=>{ console.error(error); process.exitCode=1; });
