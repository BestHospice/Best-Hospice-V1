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
 const p=await browser.newPage({viewport:{width:390,height:844}});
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
 const provider={...office,phone:'(520) 555-0132',email:'office@example.org',website:'example.org',secondaryContactEmail:'intake@example.org',street:'100 Example Lane',zip:'85701',serviceRadiusKm:40.2335,serviceZipCodes:'85701,85710,85716'};
 const subscription={state:'off',hasSubscription:false};
 let demo=false,files=0;
 await p.route('**/*',async r=>{
   const url=new URL(r.request().url()),k=url.pathname;
   if(url.origin!==origin)return r.abort();
   if(!k.startsWith('/api/')){
     const file=path.resolve(root,'.'+k);
     if(!file.startsWith(root+path.sep)||!fs.existsSync(file)||!/[.](css|html|js|woff2|svg|png|ico)$/.test(file))return r.fulfill({status:404,body:''});
     return r.fulfill({path:file});
   }
   if(r.request().method()!=='GET')writes.push([k,r.request().postDataJSON()]);
   const routes={
    '/api/provider/locations':{providers:[office],activeProviderId:office.id},
    '/api/provider-auth/add-location/targets':{status:'ok',providers:[]},
    '/api/provider-dashboard/metrics':{metrics:{totalNotifications:0},provider,subscription},
    '/api/provider/leads/count':{count:0},
    '/api/provider/leads':{leads:[],intentCounts:{all:0,standard:0,high:0,unknown:0},total:0},
    '/api/provider/job-seekers':{jobSeekers:[],activelyHiring:false},
    '/api/provider/patient-files':demo?{demo:'<p>Fictional</p>'}:{admissions:[]},
    '/api/provider/profile':{},'/api/provider/coverage':{},'/api/provider/subscription/refresh':{},
    '/api/provider/team/demo':{...office,primary:'director@example.org',members:[
      {email:'quality@example.org',permissions:[],active:true,id:'quality'},
      {email:'intake@example.org',permissions:['contacts','status'],active:true,id:'intake'}]}
   };
   if(k.endsWith('/patient-files'))files++;
   if(!Object.hasOwn(routes,k))errors.push('Unexpected API '+k);
   return r.fulfill({json:routes[k]||{}});
 });
 const el=s=>p.locator(s).first(), click=s=>el(s).click(), visible=s=>el(s).waitFor({state:'visible'});
 const shot=async name=>{
   await p.mouse.move(0,0);await p.evaluate(()=>document.fonts.ready);
   const w=p.viewportSize().width;
   const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth);
   assert(overflow<=1,name+' at '+w+' overflow '+overflow);
   assert.deepEqual(errors,[]);
   if(!out||w!==390&&!(w===1280&&name==='Home'))return;
   const base=path.join(out,'Practice-'+name+'-'+w);
   await p.evaluate(()=>window.scrollTo(0,0));
   await p.screenshot({path:base+'.png',fullPage:true});
   if(name==='Home')await p.screenshot({path:base+'-screen.png'});
   await p.emulateMedia({media:'screen'});
   const height=await p.evaluate(()=>document.documentElement.scrollHeight);
   await p.pdf({path:base+'.pdf',width:w+'px',height:(height+4)+'px',printBackground:true});
 };
 for (const width of [390,320,430,768,1280]) {
   await p.setViewportSize({width,height:844});
   const fileCount=files;
   await p.goto(home+'#leads');
   await visible('.ppanel.active #all-dates');
   assert.equal(await p.locator('.pdash-nav button').count(),4);
   await click('#practice-link');
   await visible('#practice-home');
   assert.equal(await p.locator('.pm-options a:visible').count(),4);
   assert.equal(await el('#all-dates').isVisible(),false);
   await shot('Home');
   await click('.pm-options a[href="#practice/listing"]');await visible('#prof-phone');
   assert.equal(await el('#prof-phone').inputValue(),provider.phone);
   await shot('Listing');
   await click('#prof-save');await p.waitForFunction(()=>document.querySelector('#prof-status').textContent==='Saved.');
   assert.equal(writes.at(-1)[0],'/api/provider/profile');
   await click('#practice-business a[href="#practice/coverage"]');await visible('#cov-save');
   assert(await el('#cov-save').isEnabled());
   assert((await el('input[name=cov-mode]').boundingBox()).width<30);
   await shot('Coverage');
   await click('#cov-save');await p.waitForFunction(()=>document.querySelector('#cov-status').textContent==='Coverage saved.');
   assert.equal(writes.at(-1)[1].mode,'both');
   await p.goBack();await visible('#prof-phone');
   await click('#practice-back');await visible('#manage-team');
   await click('#manage-team');await visible('#people .person');
   await shot('Team');
   await click('#add');await visible('#allow-contacts');
   assert(await el('#allow-details').isDisabled());
   await click('#cancel');await click('#back');await visible('#practice-home');
   assert.equal(files,fileCount);
   await click('.pm-options a[href="#practice/files"]');await visible('.file-notice');
   assert.equal(await p.locator('input[type=file]').count(),0);
   await shot('Files');
   await click('#practice-back');await visible('#practice-home');assert.equal(await el('#file-workspace').innerHTML(),'');
   await click('.pm-options a[href="#practice/billing"]');await visible('#billing');
   await shot('Billing');await click('#practice-back');await visible('#practice-home');
   await click('#practice-back');await visible('#all-dates');
   assert.equal(await el('#load-error').isVisible(),false);
   console.log('Passed',width);
 }
 office.access.manager=false;
 await p.goto(home+'?view=member#practice');await visible('#practice-home');
 assert.equal(await el('#manage-team').isVisible(),false);
 assert.equal(await el('#manage-team').getAttribute('href'),null);
 office.access.limited=true;
 const calls=files;
 await p.goto(home+'?view=limited#practice/files');await visible('.dash-card:not(.pending-access)');
 assert.equal(await p.locator('#practice-area').count(),0);
 assert.equal(await el('#practice-link').isVisible(),false);
 assert.equal(files,calls);
 office.access.limited=false;office.access.manager=true;demo=true;
 await p.goto(home+'#practice/files');await visible('#file-workspace iframe');
 assert.equal(await el('#file-workspace iframe').getAttribute('sandbox'),'allow-scripts');
 await p.frameLocator('#file-workspace iframe').getByText('Fictional',{exact:true}).waitFor();
 Object.assign(subscription,{state:'on',hasSubscription:true,status:'active',monthlyRate:150});
 await p.goto(home+'?billing=updated');await visible('#billing-manage');
 assert(p.url().endsWith('#practice/billing'));
 assert.equal(writes.at(-1)[0],'/api/provider/subscription/refresh');
 assert.deepEqual(errors,[]);
 console.log('Passed manager, non-manager, restricted staff, test files and billing return');
 }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
