// Integration test. Supply an empty, dedicated local database and Playwright.
// The app handles all requests. Only SendGrid and Twilio delivery are simulated.
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { chromium } = require('playwright');
const bcrypt = require('bcryptjs');
const { PrismaClient } = require('@prisma/client');
const express = require('express');
const dbUrl = new URL(process.env.TEST_DATABASE_URL);
assert.equal(dbUrl.protocol, 'postgresql:');
assert.equal(dbUrl.hostname, '127.0.0.1');
assert.equal(dbUrl.pathname, '/bh_auth_phase1_test_mfa');
assert(!dbUrl.search && !dbUrl.hash && dbUrl.port);
const secret = () => crypto.randomBytes(32).toString('base64');
const passwords = { admin:secret(), provider:secret() };
const adminEmail = 'owner@example.invalid', providerEmail = 'honolulu@example.invalid';
const cell = '+12025550123', office = '+12025550125';
const alerts=[];
const mail = new Map(), texts = new Map(), problems = [];
let browser, server, stage='seed';
let elapsed = 0;
const db = new PrismaClient({datasources:{db:{url:dbUrl.href}}});
const code = () => String(crypto.randomInt(100000,1000000));
function configure(){
  // Do not load any site credentials or permit real mail/billing jobs.
  require('dotenv').config = () => ({parsed:{}});
  for (const name of Object.keys(process.env)) {
    if (!['PATH','HOME','TMPDIR','NODE_PATH','TEST_DATABASE_URL'].includes(name)) delete process.env[name];
  }
  const createMfa = require('../provider-mfa');
  require.cache[require.resolve('../provider-mfa')].exports = options =>
    createMfa({...options, now: () => Date.now() + elapsed});
  Object.assign(process.env, {
    DATABASE_URL: dbUrl.href, NODE_ENV: 'production',
    ADMIN_LOGIN_EMAIL:adminEmail, ADMIN_PASSWORD_HASH:bcrypt.hashSync(passwords.admin,4),
    PROVIDER_MFA_KEY:secret(), ADMIN_SESSION_SECRET:secret(), PROVIDER_JWT_SECRET:secret(),
    SENDGRID_API_KEY:'SG.'+'x'.repeat(22)+'.'+'x'.repeat(43), SENDGRID_FROM_EMAIL:'no-reply@example.invalid',
    TWILIO_ACCOUNT_SID:'AC'+'1'.repeat(32), TWILIO_AUTH_TOKEN:'mock',
    TWILIO_VERIFY_SERVICE_SID:'VA'+'2'.repeat(32)
  });
  require('@sendgrid/mail').send = async msg => {
    if(msg.to==='contact@besthospice.com'){alerts.push(msg);return [{statusCode:202}];}
    assert([providerEmail,adminEmail].includes(msg.to));
    assert.equal(msg.subject,'Confirm your Best Hospice two-step sign-in setup');
    assert(!msg.trackingSettings.clickTracking.enable && !msg.trackingSettings.openTracking.enable);
    mail.set(msg.to,msg.html.match(/<strong>(\d{6})<\/strong>/)[1]);
    return [{statusCode:202}];
  };
  require('twilio').RequestClient.prototype.request = async ({uri,data,method}) => {
    assert.equal(method.toLowerCase(),'post');
    const base='https://verify.twilio.com/v2/Services/'+process.env.TWILIO_VERIFY_SERVICE_SID+'/';
    const start=uri===base+'Verifications';
    const sid=start ? 'VE'+crypto.randomBytes(16).toString('hex') : data.VerificationSid;
    if(start){
      assert.equal(data.To,cell);assert.equal(data.Channel,'sms');
      texts.set(sid,{value:code(),used:false});
    }else assert.equal(uri,base+'VerificationCheck');
    const entry=texts.get(sid);assert(entry && !entry.used);
    const valid=!start&&entry.value===data.Code;
    if(valid)entry.used=true;
    return {statusCode:start?201:200,body:{sid,service_sid:process.env.TWILIO_VERIFY_SERVICE_SID,
      channel:'sms',to:cell,status:valid?'approved':'pending',valid}};
  };
}
async function start(){
  configure();
  assert.equal(await db.provider.count(),0);
  assert.equal(await db.providerUser.count(),0);
  const site=await db.provider.create({data:{name:'test',city:'Honolulu',state:'HI',zip:'96813',
    address:'Test',lat:21.31,lon:-157.86,serviceRadiusKm:1,internalRole:'cms_reference',
    email:providerEmail,providerLoginEmail:providerEmail,phone:office}});
  await db.providerUser.create({data:{email:providerEmail,emailVerifiedAt:new Date(),
    passwordHash:await bcrypt.hash(passwords.provider,4),activeProviderId:site.id,links:{create:{providerId:site.id}}}});
  stage='boot';
  const origin=await new Promise((resolve,reject)=>{
    // Bind the complete Express app to loopback instead of launching scheduled jobs.
    express.application.listen=function(){
      server=http.createServer(this);
      server.on('error',reject);
      server.listen(0,'127.0.0.1',()=>resolve('http://127.0.0.1:'+server.address().port));
      return server;
    };
    require('../server');
  });
  return {site,origin};
}
async function test(){
  const {site,origin}=await start();
  stage='unmatched alert';
  const response=await fetch(origin+'/api/waitlist/notify',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({zip:'02110',contactPhone:'205-555-0199',contactEmail:'fiction@example.invalid',timeline:'Example timing'})});
  assert.equal(response.status,200);
  await response.json();
  assert.equal(alerts.length,1);
  const alert=alerts[0];
  assert(!alert.trackingSettings.clickTracking.enable && !alert.trackingSettings.openTracking.enable);
  assert.doesNotMatch(JSON.stringify(alert),/02110|555|fiction|Example timing|token=|leadId/i);
  const link='https://www.besthospice.com/admin-main.html?view=unmatched';
  assert(alert.html.includes('href="'+link+'"')&&alert.text.includes(link));
  stage='launch';
  browser=await chromium.launch({channel:'chrome',headless:true});
  for(const role of ['provider','admin']){
    const admin=role==='admin', email=admin?adminEmail:providerEmail;
    const login=admin?'/admin-main.html?view=unmatched':'/provider-dashboard.html?next=leads';
    const dashboard=admin?'/admin-main.html?view=unmatched':'/provider-dashboard-home.html#leads';
    for(const first of [true,false]){
      const viewport=first?{width:375,height:812}:{width:1366,height:900};
      // Playwright's serviceWorkers:block shim reads navigator.serviceWorker
      // in opaque sandbox frames. Only stub registration on the main page.
      const ctx=await browser.newContext({viewport});
      await ctx.addInitScript(()=>{
        if(window===window.top && navigator.serviceWorker){
          navigator.serviceWorker.register=async()=>undefined;
        }
      });
      const pg=await ctx.newPage();
      pg.setDefaultTimeout(6000);
      await ctx.route('**/*',route=>new URL(route.request().url()).origin===origin?route.continue():route.abort());
      pg.on('pageerror',e=>problems.push([role,e.name,e.stack?.split('\n')[1]?.replace(/http[^ ]+/g,'[local]')]));
      pg.on('response',res=>{if(res.status()>=500)problems.push([role,new URL(res.url()).pathname,res.status()])});
      const step=s=>{stage=role+' '+(first?'setup ':'return ')+s;};
      const status=path=>pg.evaluate(async path=>(await fetch(path,{cache:'no-store'})).status,path);
      async function locked(){
        assert.equal(await status('/api/admin/session'),401);
        assert.equal(await status('/api/admin/hawaii-test'),401);
        assert.equal((await ctx.request.get(origin+'/admin-main.html',{maxRedirects:0})).status(),302);
        assert.equal(await status('/api/provider/locations'),401);
        assert.equal(await status('/api/provider/patient-files'),401);
        assert.equal(await status('/api/admin/territory/leads?view=list'),401);
        assert.equal(await status('/patient-files-demo.html'),404);
        assert.equal((await ctx.cookies()).filter(c=>c.name.startsWith('bh_admin')).length,0);
        assert(!await pg.evaluate(()=>localStorage.getItem('provider_jwt')));
      }
      step('login');
      const count=texts.size;mail.delete(email);
      await pg.goto(origin+login);await locked();
      await pg.fill(admin?'#admin-email':'#login-email',email);
      await pg.fill(admin?'#admin-password':'#login-password',passwords[role]);
      if(admin&&first)await pg.check('#admin-remember');
      await pg.click(admin?'#admin-login-btn':'#login');
      const next=()=>pg.click('#mfa-submit');
      if(first){
        step('email');await pg.waitForSelector('#mfa-code');assert(mail.has(email));await locked();
        await pg.fill('#mfa-code','000000');await next();
        await pg.locator('#mfa-status').filter({hasText:'didn’t work'}).waitFor();await locked();
        await pg.fill('#mfa-code',mail.get(email));await next();
        step('choose mobile');await pg.waitForSelector('#mfa-number');
        assert.equal(await pg.inputValue('#mfa-number'),'');await locked();
        await pg.check('#mfa-consent');
        if(!admin){
          step('office rejected');await pg.fill('#mfa-number',office);await next();
          await pg.locator('#mfa-status').filter({hasText:'listed office'}).waitFor();
        }
        await pg.fill('#mfa-number',cell);
      }else{
        step('saved mobile');await pg.locator('#mfa-instructions').filter({hasText:'ending in 0123'}).waitFor();
        assert(await pg.isHidden('#mfa-number'));assert(!mail.has(email));
      }
      assert.equal(texts.size,count);
      step('request SMS');await next();await pg.locator('#mfa-heading').filter({hasText:'Check your texts'}).waitFor();
      await locked();assert.equal(texts.size,count+1);
      assert(await pg.isDisabled('#mfa-resend'));
      assert.equal(await pg.isVisible('#mfa-saved'),first);
      if(first)await pg.check('#mfa-saved');
      assert(await pg.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
      step('wrong code');await pg.fill('#mfa-code','000000');await next();
      await pg.locator('#mfa-status').filter({hasText:'didn’t work'}).waitFor();await locked();
      step('confirm SMS');const last=Array.from(texts.values()).at(-1);
      await pg.fill('#mfa-code',last.value);await next();await pg.waitForURL(origin+dashboard);
      assert(last.used);
      step('dashboard');
      if(admin){
        await pg.waitForSelector('#dashboard');
        step('private unmatched inbox');
        const top=pg.locator('.panel.active #terr-body tr').first();
        await top.waitFor();
        assert.match(await top.innerText(),/fiction@example.invalid/);
        assert.equal(await top.locator('a[href^="tel:"]').getAttribute('href'),'tel:+12055550199');
        if(first)assert(await top.evaluate(el=>el.getBoundingClientRect().right<=innerWidth));
        const inbox=await pg.evaluate(async()=>{
          const r=await fetch('/api/admin/territory/leads?view=list',{cache:'no-store'});
          return [r.status,r.headers.get('cache-control')];
        });
        assert.deepEqual(inbox,[200,'private, no-store']);
        console.log('PASS admin link opens unmatched requests after MFA',viewport.width);
        // Use Chrome's own secure-cookie policy for the loopback origin.
        assert.equal(await status('/api/admin/session'),200);
        const cookie=(await ctx.cookies()).find(c=>c.name==='bh_admin_session_mfa_v1');
        assert(cookie.httpOnly && cookie.secure && cookie.sameSite==='Lax');
        assert(Math.abs(cookie.expires-Date.now()/1000-(first?2592000:43200))<30);
        const locations=await pg.evaluate(async()=> (await fetch('/api/admin/hawaii-test')).json());
        assert.equal(locations.providers.length,1);assert.equal(locations.providers[0].id,site.id);
        assert.equal(await status('/api/provider/locations'),401);
        await pg.reload();await pg.waitForSelector('#dashboard');
        if(!first){
          elapsed=0;
          await require('./check-provider-team')({db,browser,origin,adminPage:pg,step});
        }
        step('sign out');
        const menu=pg.getByRole('button',{name:'Open menu',exact:true});
        if(await menu.isVisible()) await menu.click();
        await pg.getByRole('button',{name:'Sign out',exact:true}).click();
        await pg.waitForURL('**/admin.html*');
      }else{
        await pg.locator('#welcome').filter({hasText:/^test$/}).waitFor();
        await pg.locator('.ppanel.active #all-dates').waitFor();
        const loc=await pg.evaluate(async()=>{const r=await fetch('/api/provider/locations',{headers:{Authorization:'Bearer '+localStorage.getItem('provider_jwt')}});return await r.json()});
        assert.equal(loc.providers.length,1);assert.equal(loc.activeProviderId,site.id);
        assert.equal(loc.providers[0].city,'Honolulu');assert.equal(await status('/api/admin/session'),401);
        await pg.reload();await pg.locator('#welcome').filter({hasText:/^test$/}).waitFor();
        await pg.locator('.ppanel.active #all-dates').waitFor();
        step('Hawaii test file isolation');
        const files=async (office=site.id)=>pg.evaluate(async id=>{
          const r=await fetch('/api/provider/patient-files',{headers:{
            Authorization:'Bearer '+localStorage.getItem('provider_jwt'),'X-Provider-Location':id}});
          const body=await r.json();
          return [r.status,!!body.demo,body.demo?.includes('Non-covered items addendum')||false,r.headers.get('cache-control')];
        },office);
        assert.deepEqual(await files(),[200,true,true,'private, no-store']);
        assert.equal((await files('different-office'))[0],403);
        if(first){
          const change=async data=>db.provider.update({where:{id:site.id},data});
          await change({state:'AZ'});
          assert.deepEqual((await files()).slice(0,2),[200,false]);
          await change({state:'HI',internalRole:null});
          assert.deepEqual((await files()).slice(0,2),[200,false]);
          await change({internalRole:'cms_reference'});
          const second=await db.provider.create({data:{name:'extra',city:'Test',state:'HI',zip:'96813',
            address:'Test',lat:21.31,lon:-157.86,serviceRadiusKm:1,internalRole:'cms_reference',email:'other@example.invalid'}});
          assert.deepEqual((await files()).slice(0,2),[200,false]);
          await db.provider.delete({where:{id:second.id}});
        }
        await pg.goto(origin+'/provider-dashboard-home.html#practice/files');
        const frame=pg.locator('#file-workspace iframe');
        await frame.waitFor();
        assert.equal(await frame.getAttribute('sandbox'),'allow-scripts');
        const sample=pg.frameLocator('#file-workspace iframe');
        await sample.locator('[data-file="104"]').click();
        await sample.locator('.event:visible').filter({hasText:'Non-covered items addendum'}).waitFor();
        await pg.goto(origin+dashboard);
        await pg.locator('.ppanel.active #all-dates').waitFor();
        console.log('PASS Hawaii demo isolated by account, role and location at',viewport.width);
        step('sign out');await pg.click('#logout');await pg.waitForURL('**/provider-dashboard.html');
      }
      await locked();await ctx.close();
      if(first) elapsed += 61000; // Simulate returning after the SMS cooldown.
      console.log('PASS',role,first?'first sign-in':'repeat sign-in',viewport.width,'password, MFA, role-specific dashboard, refresh, logout');
    }
  }
  assert.deepEqual(problems,[]);
}
test().catch(e=>{console.error('FAIL',stage,e.name,e.code||'',problems.slice(0,4),e.stack.split('\n').filter(l=>/test-mfa-dashboards|check-provider-team/.test(l)).slice(-2));process.exitCode=1})
.finally(async()=>{if(browser)await browser.close();if(server)server.close();await db.$disconnect();process.exit(process.exitCode||0);});
