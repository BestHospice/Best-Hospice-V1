// Run with Playwright and, optionally, a screenshot directory as argv[2].
// Every request is intercepted. No account credentials or external services.
'use strict';
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const root=path.resolve(__dirname,'..'),out=process.argv[2];
const origin='https://preview.invalid',home=origin+'/provider-dashboard-home.html';
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.BH_BROWSER,headless:true});
 try {
 const p=await browser.newPage({deviceScaleFactor:out?2:1,viewport:{width:390,height:844}});
 const errors=[],writes=[];
 p.setDefaultTimeout(3500);
 p.on('pageerror',e=>errors.push(e.message));
 // The Hawaii patient sample runs in a sandboxed iframe with no storage.
 await p.addInitScript(()=>{
   if (window === window.top && location.origin === 'https://preview.invalid') {
     localStorage.setItem('provider_jwt','fictional');
   }
 });
 const office={id:'demo',name:'Desert Willow Hospice',city:'Tucson',state:'AZ',access:{manager:true,limited:false,permissions:[]}};
 const provider={...office,qualityWork:true,phone:'(520) 555-0132',email:'office@example.org',website:'example.org',secondaryContactEmail:'intake@example.org',street:'100 Example Lane',zip:'85701',serviceRadiusKm:40.2335,serviceZipCodes:'85701,85710,85716'};
 const subscription={state:'off',hasSubscription:false};
 let full=true;
 await p.route('**/*',async r=>{
   const url=new URL(r.request().url()),k=url.pathname;
   if(url.origin!==origin)return r.abort();
   if(!k.startsWith('/api/')){
     const file=path.resolve(root,'.'+k);
     if(!file.startsWith(root+path.sep)||!fs.existsSync(file)||!/[.](css|html|js|woff2|svg|png|ico)$/.test(file))return r.fulfill({status:404,body:''});
     return r.fulfill({path:file});
   }
   if(r.request().method()!=='GET')writes.push([k,r.request().postDataJSON()]);
   const available={status:'available'};
   const routes={
    '/api/provider/intelligence/capabilities':{provider,capabilities:{bestHospiceLeadAnalytics:available,providerFunnelV1:available,...(full?{cmsMarketOverlap:available,cmsQuality:available,cmsCompetitors:available,cmsRosterChanges:available}:{})}},
    '/api/provider-intelligence/my-market':{status:'no_service_area'},
    '/api/provider-intelligence/quality':{status:'no_quality_data'},
    '/api/provider/business-review/highlight':{},
    '/api/provider-intelligence/competitors':{status:'no_service_area'},
    '/api/provider-intelligence/roster-changes':{status:'no_history'},
    '/api/provider/locations':{providers:[office],activeProviderId:office.id},
    '/api/provider-auth/add-location/targets':{status:'ok',providers:[]},
    '/api/provider-dashboard/metrics':{metrics:{totalNotifications:12},provider,subscription},
    '/api/provider/leads/count':{count:0},
    '/api/provider/leads':{leads:[{leadId:'example',createdAt:'2026-12-29T15:00:00Z',intent:'high_intent',clientName:'Fictional example',clientPhone:'(520) 555-0144',zip:'85701',submittedBy:'Example',outcomeStatus:'contacted'}],intentCounts:{all:12,standard:9,high_intent:3,unknown:0},total:12},
    '/api/provider/overview':{locations:[office],groups:[],cmsEnabled:false},
    '/api/provider/job-seekers':{jobSeekers:[],activelyHiring:false},
    '/api/provider/patient-files':{admissions:[]},
    '/api/provider/profile':{},'/api/provider/coverage':{},'/api/provider/subscription/refresh':{},
    '/api/provider/team/demo':{...office,primary:'director@example.org',members:[
      {email:'quality@example.org',permissions:[],active:true,id:'quality'},
      {email:'intake@example.org',permissions:['contacts','status'],active:true,id:'intake'}]}
   };
   if(!Object.hasOwn(routes,k))errors.push('Unexpected API '+k);
   return r.fulfill({json:routes[k]||{}});
 });
 const el=s=>p.locator(s).first(), click=s=>el(s).click(), visible=s=>el(s).waitFor({state:'visible'});
 const shot=async name=>{
   await p.mouse.move(0,0);await p.evaluate(async()=>Promise.all(document.getAnimations().filter(a=>a.effect.getTiming().iterations===1).map(a=>a.finished.catch(()=>{}))));await p.evaluate(()=>document.fonts.ready);
   const w=p.viewportSize().width;
   const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth);
   if(out&&[390,1280].includes(w))await p.screenshot({path:path.join(out,'Portal-'+name+'-'+w+'.png'),fullPage:['Home','Reports','Market','Competitors','Leads'].includes(name)});
   assert(overflow<=1,name+' at '+w+' overflow '+overflow);
   assert.deepEqual(errors,[]);
 };
 for(const width of [390,320,430,768,1280]){
   await p.setViewportSize({width,height:850});
   await p.goto(home);
   await visible('.hub-open #quality-work-link');
   await shot('Home');
   assert(await el('#hub a[href="#leads"] strong').evaluate(e=>getComputedStyle(e).color!==getComputedStyle(e.closest('a')).backgroundColor));
   assert(!await el('#all-dates').isVisible());
   await p.evaluate(()=>{window.trackSettled=false;document.querySelector('#hub-track').addEventListener('scrollend',()=>{window.trackSettled=true},{once:true})});
   await click('.hub-arrows button:last-child');
   await p.waitForFunction(()=>window.trackSettled);
   await p.waitForFunction(()=>{
     const track=document.querySelector('#hub-track');
     const step=track.firstElementChild.getBoundingClientRect().width+parseFloat(getComputedStyle(track).columnGap);
     return Math.abs(track.scrollLeft - Math.min(step,track.scrollWidth-track.clientWidth)) < 1;
   });
   await p.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve()))));
   await shot('Reports');
   await p.evaluate(()=>document.querySelector('#hub-track').scrollBy({left:9999,behavior:'instant'}));
   await p.waitForFunction(()=>document.querySelector('.hub-arrows button:last-child').disabled);
   await click('#hub .hub-daily a:first-child');await visible('#all-dates');await visible('[data-status-btn]');await shot('Leads');
   await click('#referral-filters summary');await visible('#since-date');await click('#all-dates');
   await click('.pbar .nav-arrow:last-child');assert(p.url().endsWith('#performance'));
   await click('.pbar .nav-arrow');await visible('#all-dates');
   await click('.portal-home');await visible('.hub-open #hub');
   await click('#hub .hub-links summary');await click('#hub a[href="#jobs"]');await visible('#actively-hiring-toggle');
   await click('.portal-home');await click('#practice-link');await visible('#practice-home');await shot('Practice');
   await click('.portal-home');await visible('.hub-open #hub');
   await click('#hub-track a:first-child');await visible('#mi-title');
   await click('#mi-nav button:first-child');await shot('Market');
   await click('#mi-nav button:nth-child(3)');await visible('#comp-toggle');await shot('Competitors');
   await click('#mi-next');await visible('[data-section="Quality"].active');
   await click('#mi-prev');await visible('#comp-toggle');
   await click('.portal-home');await visible('.hub-open #hub');
   await click('#hub a[href="#leads"]');
   await p.getByText('Referral totals & trends',{exact:true}).click();await visible('#m-total-notifs');
   await click('.portal-home');await visible('.hub-open #hub');
   full=false;
   await p.goto(origin+'/provider-intelligence.html#Quality');await visible('#mi-title');
   assert(!await el('#mi-nav').isVisible());assert(await el('#pf-toggle').isVisible());
   full=true;
   console.log('Passed',width);
 }
 for(const name of ['report','review','actions','demo','team','overview']){
   await p.setViewportSize({width:390,height:844});
   await p.goto(origin+'/provider-'+name+'.html?sample=1');
   await visible('.portal-home');await shot(name);
   await click('.portal-home');await visible('.hub-open #hub');
 }
 assert.deepEqual(errors,[]);assert.deepEqual(writes,[]);
 }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
