'use strict';
// Only use an explicitly disposable loopback test database.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { PrismaClient } = require('@prisma/client');
const { createProviderEnrollment } = require('../provider-enrollment');
const { registerDashboardAccess, ensureDashboardGrants } = require('../provider-dashboard-access');
const url = new URL(process.env.TEST_DATABASE_URL);
assert(['127.0.0.1','localhost'].includes(url.hostname) && /^\/bh_auth_phase1_test_access$/.test(url.pathname) && !url.search && !url.hash);
const db = new PrismaClient({ datasources: { db: { url: url.href } } });
let time = Date.now();
const enroll = createProviderEnrollment({ prisma:db, secret:'fixture', now:()=>new Date(time), hashPassword:async()=> 'fixture-hash' });
const handlers = {};
const app = {};
for (const name of ['get','post','delete']) app[name] = (path, fn) => { handlers[name] = fn; };
registerDashboardAccess(app, db, req=>req.admin);
const guest='staff@example.org';
async function request(method, id='west', email=guest, grantId, admin=true, site='same-origin') {
  const res={code:200, set(){}, status(n){this.code=n;return this;}, json(data){this.body=data;}};
  await handlers[method]({params:{id, grantId},body:{email},admin,get:n=>n==='Sec-Fetch-Site'?site:'manage'},res);
  return res;
}
const start=(providerId='west',providerEmail=guest)=>enroll.start({providerId,providerEmail});
const finish=(r,providerId='west')=>enroll.complete({email:guest, providerId,challengeId:r.challengeId,code:r.delivery.code,password:'test-password'});
const list=async()=> (await request('get')).body.users;
const links=async id=>(await db.providerUserProvider.findMany({where:{providerUserId:id}})).map(l=>l.providerId).sort();
(async()=>{
  await ensureDashboardGrants(db);
  await ensureDashboardGrants(db);
  await db.providerUserProvider.deleteMany();
  await db.providerUser.deleteMany();
  await db.provider.deleteMany();
  await db.rateLimitEvent.deleteMany();
  for(const id of ['west','east','internal']) await db.provider.create({data:{id,name:id,email:guest,secondaryContactEmail:'notifications@example.org',
    providerLoginEmail:'owner@example.org',internalRole:id==='internal'?'cms_reference':null,address:'Example',city:'Test',state:'AZ',zip:'85000',lat:0,lon:0,serviceRadiusKm:10}});
  const owner=await db.providerUser.create({data:{email:'owner@example.org',passwordHash:'unchanged',emailVerifiedAt:new Date(),activeProviderId:'west',links:{create:{providerId:'west'}}}});
  assert.equal((await request('post','west',guest,null,false)).code,401);
  assert.equal((await request('post','west',guest,null,true,'cross-site')).code,403);
  assert.equal((await request('post','internal')).code,404);
  assert.equal((await request('post','west','bad@example.org,other@example.org')).code,400);
  assert.equal((await request('post','west','OWNER@example.org')).code,409);
  assert.equal((await start()).status,'invalid_request');
  assert.equal((await start('west','notifications@example.org')).status,'invalid_request');
  assert.equal((await request('post','west',' STAFF@example.org ')).code,200);
  assert.equal((await request('post')).code,409);
  assert.equal((await start('east')).status,'invalid_request');
  let [grant]=await list(); assert.equal(grant.active,false);
  assert.equal((await request('delete','east',guest,grant.id)).code,409);
  const old=await start();
  assert.equal(old.delivery.email,guest);
  assert.equal((await request('delete','west',guest,grant.id)).code,200);
  assert.equal((await finish(old)).status,'restart_required');
  assert.equal((await request('post')).code,200);
  assert.equal((await finish(old)).status,'restart_required');
  time+=61000;
  const challenge=await start();
  assert.equal((await finish(challenge,'east')).status,'restart_required');
  const {accountId,status}=await finish(challenge); assert.equal(status,'enrolled');
  assert.deepEqual(await links(accountId),['west']);
  [grant]=await list();assert.equal(grant.active,true);
  assert.equal((await request('delete','west',guest,grant.id)).code,200);
  assert.equal((await start()).status,'invalid_request');
  assert.deepEqual(await links(accountId),[]);
  assert.equal((await db.providerUser.findUnique({where:{id:accountId}})).activeProviderId,null);
  console.log('PASS session, scope, duplicate, primary, contact isolation, revocation and stale code checks');
  const src=fs.readFileSync('server.js','utf8');
  const region=src.slice(src.indexOf('// Provider auth: login'),src.indexOf('// PUBLIC list of providers.'));
  let login;
  new Function('app','authRateLimit','prisma','bcrypt','jwt','PROVIDER_JWT_SECRET','providerEnrollment','providerMfa',region)(
    {post:(_p,_l,fn)=>{login=fn;}},()=>{},db,{compare:async()=>true},{sign:()=> 'fixture'},'fixture',enroll,
    {respond:async(res,fn)=>res.json(await fn()),begin:async id=>{assert.equal(id,accountId);return {status:'verify'};}});

  async function signIn(){
    const res={code:200,set(){},status(n){this.code=n;return this;},json(data){this.body=data;}};
    await login({body:{email:guest,password:'fixture'}},res);return res;
  }
  assert.equal((await signIn()).code,403);
  await request('post','east');
  assert.deepEqual((await signIn()).body,{status:'verify'});
  assert.deepEqual((await enroll.targets(accountId)).providers.map(p=>p.id),['east']);
  for(const providerId of ['east','west']){
    if(providerId==='west') await request('post','west');
    time+=61000;
    const r=await enroll.startAddLocation(accountId,{providerId});
    assert.equal(r.delivery.email,guest);
    assert.equal((await enroll.completeAddLocation(accountId,{providerId,challengeId:r.challengeId,code:r.delivery.code})).status,'associated');
  }
  assert.deepEqual((await signIn()).body,{status:'verify'});assert.equal((await links(accountId)).length,2);
  const current=(await list())[0];
  assert.equal((await request('delete','west',guest,current.id)).code,200);
  assert.deepEqual(await links(accountId),['east']);
  assert.deepEqual((await signIn()).body,{status:'verify'});assert.equal((await links(accountId)).length,1);
  assert.deepEqual(await links(owner.id),['west']);
  assert.deepEqual(await db.providerUser.findUnique({where:{id:owner.id}}),owner);
  const office=await db.provider.findUnique({where:{id:'west'}});
  assert.equal(office.providerLoginEmail,owner.email);
  assert.equal(office.email,guest);assert.equal(office.secondaryContactEmail,'notifications@example.org');
  console.log('PASS separate sign-ins, re-authorization, add-location, other offices and original owner preserved');
})().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>db.$disconnect());
