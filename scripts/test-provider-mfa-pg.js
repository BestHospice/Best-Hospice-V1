// Run against a dedicated, explicitly local database. No real outbound delivery.
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto');
const { PrismaClient }=require('@prisma/client');
const otp=require('otpauth'),jwt=require('jsonwebtoken'),bcrypt=require('bcryptjs');
const url=new URL(process.env.TEST_DATABASE_URL);
assert.equal(url.hostname,'127.0.0.1');
assert.equal(url.pathname,'/bh_auth_phase1_test_mfa');
assert(!url.search && !url.hash);
const db=new PrismaClient({datasources:{db:{url:url.href}}});
const src=fs.readFileSync('server.js','utf8');
const keyBase64=crypto.randomBytes(32).toString('base64'), signingKey=crypto.randomBytes(32).toString('hex');
let time=Date.now(),mail,fail=false;
const opts={prisma:db,signingKey,keyBase64,now:()=>time,sendCode:async(email,code)=>{
  if(fail) throw Error('synthetic delivery failure');
  mail={email,code};
}};
const make=require('../provider-mfa');
const mfa=make(opts);
const routes={};
const app={post:(p,...h)=>{routes[p]=h.at(-1);}};
const extract=(a,b)=>src.slice(src.indexOf(a),src.indexOf(b,src.indexOf(a)));
const enrollment=require('../provider-enrollment').createProviderEnrollment({prisma:db,secret:signingKey,
  hashPassword:p=>bcrypt.hash(p,4)});
const signup=extract('// MFA uses a random','// Add Location never uses');
const login=extract('// Provider auth: login','// PUBLIC list of providers.');
new Function('app','prisma','bcrypt','providerMfa','authRateLimit','require','PROVIDER_JWT_SECRET','EMAIL_ENABLED','sendGenericEmail',signup+login)(
  app,db,bcrypt,mfa,()=>{},()=>({createProviderEnrollment:()=>enrollment}),signingKey,false,()=>{throw Error()});
const guard=new Function('providerMfa',extract('async function requireProviderAuth','async function getProviderContext')+';return requireProviderAuth;')(mfa);
const res=()=>({code:200,set(k,v){this[k]=v;},status(c){this.code=c;return this;},json(body){this.body=body;}});
async function api(path,body,status=200) {
  const r=res();await routes['/api/provider-auth/'+path]({body},r);
  assert.equal(r.code,status,path+' returned '+r.code);
  if(status===200) assert.match(r['Cache-Control'],/no-store/);
  if(path!=='mfa'||status!==200) assert(!r.body.token);
  assert(!r.body.delivery && !r.body.uri);
  return r.body;
}
async function check(token,expected){
  let granted=false;const r=res(),req={headers:{authorization:'Bearer '+token}};
  await guard(req,r,()=>{granted=req.providerUserId;});
  assert.equal(granted,expected);if(!expected)assert.equal(r.code,401);
}
const email='test@example.invalid',password='example-password';
const begin=(extra={},status)=>api('login',{email,password,...extra},status);
const finish=(p,code,status,recover=false)=>api('mfa',{challenge:p.challenge,code,recover},status);
const getCode=p=>new otp.TOTP({secret:p.manualKey}).generate({timestamp:time});
(async()=>{
  await db.providerUserProvider.deleteMany();await db.providerUser.deleteMany();await db.provider.deleteMany();
  await db.rateLimitEvent.deleteMany();
  for(const id of ['a','b'])await db.provider.create({data:{id,name:'Fictional '+id,address:'Test',email,providerLoginEmail:email,city:'Test',state:'HI',zip:'96813',lat:0,lon:0,serviceRadiusKm:1}});
  const user=await db.providerUser.create({data:{email,emailVerifiedAt:null,passwordHash:await bcrypt.hash(password,4),
   activeProviderId:'a',links:{create:[{providerId:'a'},{providerId:'b'}]}}});
  await check(jwt.sign({sub:user.id},signingKey),false);
  await begin({password:'wrong'},401);
  await begin({providerId:'unlinked'},403);
  const start=await begin({providerId:'b',justEnrolled:true});
  assert.deepEqual(Object.keys(start).sort(),['challenge','status']);assert.equal(start.status,'email');assert.equal(mail.email,email);
  assert.equal((await db.providerUser.findUnique({where:{id:user.id}})).activeProviderId,'a');
  await begin({},429);
  await check(start.challenge,false);
  await finish(start,'bad',401);
  assert.equal((await db.providerUser.findUnique({where:{id:user.id}})).emailVerifiedAt,null);
  const setup=await finish(start,mail.code);
  assert.ok((await db.providerUser.findUnique({where:{id:user.id}})).emailVerifiedAt);
  assert.equal(setup.status,'setup');assert(setup.qr.startsWith('data:image/png;base64,'));
  await finish(start,mail.code,401);
  const raw=JSON.stringify(await db.$queryRaw`SELECT * FROM "ProviderMfa"`);
  for(const s of [setup.manualKey,setup.challenge,setup.recovery.replaceAll('-','')])assert(!raw.includes(s));
  await finish(setup,'wrong',401);
  const races=await Promise.all([1,2].map(()=>mfa.finish({challenge:setup.challenge,code:getCode(setup)})));
  assert.equal(races.filter(x=>x.token).length,1);
  const first=races.find(x=>x.token);assert.equal(first.locationCount,2);await check(first.token,user.id);
  assert.equal((await db.providerUser.findUnique({where:{id:user.id}})).activeProviderId,'b');
  assert.equal(jwt.decode(first.token).exp-jwt.decode(first.token).iat,28800);
  console.log('PASS existing account, location selection, legacy token denial, private QR setup, concurrent submission');
  const verify=await begin();assert.equal(verify.status,'verify');assert(!verify.manualKey);
  await finish(verify,getCode(setup),401);
  time+=30000;
  const next=await finish(verify,getCode(setup));await check(next.token,user.id);
  const old=await begin();const live=await begin();
  await finish(old,'123456',401);
  time+=6*60000;await finish(live,getCode(setup),401);
  const recovery=await begin();
  const replace=await finish(recovery,setup.recovery,200,true);
  assert(!replace.token);assert.notEqual(replace.manualKey,setup.manualKey);
  const replacement=await finish(replace,getCode(replace));await check(replacement.token,user.id);
  await check(next.token,false);await finish(await begin(),setup.recovery,401,true);
  console.log('PASS app login, replay prevention, expiration, replacement and revocation');
  time+=16*60000;
  for(let i=0;i<5;i++)await finish(await begin(),'bad',i===4?429:401);
  await begin({},429);time+=16*60000;
  const pending=await begin();
  await db.providerUser.update({where:{id:user.id},data:{passwordHash:await bcrypt.hash('new',4)}});
  await finish(pending,getCode(replace),401);await check(replacement.token,false);
  await assert.rejects(()=>make({...opts,keyBase64:''}).begin(user.id));
  await db.providerUserProvider.deleteMany();await db.providerUser.deleteMany();
  const invite=await enrollment.start({providerEmail:email,providerId:'a'});
  const fresh=await api('complete',{email,password,providerId:'a',code:invite.delivery.code,challengeId:invite.challengeId});
  assert.equal(fresh.status,'setup');assert(!fresh.token);
  const newUser=await db.providerUser.findUnique({where:{email}});
  fail=true;await begin({},503);fail=false;time+=61000;
  const retry=await begin();const newSetup=await finish(retry,mail.code);
  const signed=await finish(newSetup,getCode(newSetup));await check(signed.token,newUser.id);
  await db.providerUserProvider.deleteMany({where:{providerUserId:newUser.id}});
  await db.providerUser.delete({where:{id:newUser.id}});
  await check(signed.token,false);
  console.log('PASS account throttling, changed credentials, missing key, signup, failed email, restart, deleted account');
})().catch(e=>{console.error(e.name,e.code||'',e.stack.split('\n').filter(x=>x.includes(' at ')).slice(-4));process.exitCode=1;}).finally(()=>db.$disconnect());
