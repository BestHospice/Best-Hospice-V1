'use strict';
// Disposable local database only. Exercise the transport with a fake Verify client.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const {PrismaClient}=require('@prisma/client');
const url=new URL(process.env.TEST_DATABASE_URL);
assert.equal(url.hostname,'127.0.0.1');assert.equal(url.pathname,'/bh_auth_phase1_test_mfa');
assert(!url.search&&!url.hash);
const db=new PrismaClient({datasources:{db:{url:url.href}}});
const make=require('../provider-mfa');
const {verificationService,normalizeMobile}=require('../mfa-sms');
const serviceSid='VA'+'1'.repeat(32);
const cell='+12025550123',other='+12025550124',desk='+12025550125';
let time=Date.now(),mail,offline=false,sent=[],seq=0;
const deliveries=new Map();
const sms=verificationService({TWILIO_ACCOUNT_SID:'fixture',TWILIO_AUTH_TOKEN:'test',TWILIO_VERIFY_SERVICE_SID:serviceSid},()=>({verify:{v2:{services:id=>{
 assert.equal(id,serviceSid);
 return {
   verifications:{create:async({to,channel})=>{
    if(offline)throw Error('Offline');
    const sid='VE'+String(++seq).padStart(32,'0');
    sent.push(to);const info={sid,to,channel,serviceSid,status:'pending'};deliveries.set(sid,info);return info;
   }},
   verificationChecks:{create:async({verificationSid,code})=>{
    const v=deliveries.get(verificationSid);
    if(code==='999999')return {...v,to:desk,status:'approved',valid:true};
    if(code!=='123456')return v;
    deliveries.delete(verificationSid);return {...v,status:'approved',valid:true};
   }}
 };
}}}}));
const opts={prisma:db,signingKey:crypto.randomBytes(32).toString('hex'),keyBase64:crypto.randomBytes(32).toString('base64'),
 sms,now:()=>time,sendCode:async(to,code)=>{mail=code;}};
const mfa=make(opts),admin={id:'owner',email:'owner@example.invalid',passwordHash:'fixture'};
const adminOpts={...opts,admin,signingKey:crypto.randomBytes(32).toString('hex')};
const own=make(adminOpts);
const act=(c,p,m=mfa)=>m.finish({challenge:c.challenge,...p});
const valid={code:'123456'};
const send={action:'send',mobile:cell,consent:true};
(async()=>{
 assert.equal(normalizeMobile('(202) 555-0123'),cell);
 assert.equal(normalizeMobile('+44 20 5555 0123'),null);
 await db.providerUserProvider.deleteMany();await db.providerUser.deleteMany();await db.provider.deleteMany();
 await own.ensure();await db.$executeRaw`DELETE FROM "AdminMfa"`;
 for(const id of ['a','b'])await db.provider.create({data:{id,name:'Synthetic',email:id+'@example.invalid',address:'Test',city:'Test',state:'AZ',zip:'85000',lat:0,lon:0,serviceRadiusKm:1,phone:id==='b'?'(202) 555-0125':null}});
 const u=await db.providerUser.create({data:{email:'staff@example.invalid',passwordHash:'fixture',emailVerifiedAt:new Date(),links:{create:[{providerId:'a'},{providerId:'b'}]}}});
 const begin=()=>mfa.begin(u.id,{verifiedHash:u.passwordHash});
 const email=await begin();
 assert.equal(email.status,'email');assert.equal(sent.length,0);
 const choice=await act(email,{code:mail});
 assert.equal(choice.status,'choose');
 for(const p of [{...send,consent:false},{...send,mobile:desk},{...send,mobile:''},{...send,mobile:'+440000000000'}])assert.equal((await act(choice,p)).status,'retry');
 assert(!sent.length);
 const smsSetup=await act(choice,send);
 assert(smsSetup.recovery&&!smsSetup.token);assert.equal(smsSetup.last4,'0123');
 assert.equal((await act(smsSetup,send)).status,'retry');
 assert.equal((await act(smsSetup,{code:'999999'})).status,'invalid_code');
 assert.equal((await act(smsSetup,valid,own)).status,'restart_required');
 const verified=await act(smsSetup,valid);
 assert.equal(await mfa.session(verified.token),u.id);assert.equal(verified.locationCount,2);
 assert.equal((await act(smsSetup,valid)).status,'restart_required');
 const state=JSON.stringify(await db.$queryRaw`SELECT state FROM "ProviderMfa"`);
 assert(!state.includes(cell.slice(2)));assert.equal((await db.provider.findUnique({where:{id:'b'}})).phone,'(202) 555-0125');
 console.log('PASS existing user, work email, office exclusion, consent, masked and encrypted mobile, replay rejection');
 time+=61000;
 const prompt=await begin();
 assert.equal(prompt.status,'text');assert.equal(prompt.last4,'0123');
 const repeat=await act(prompt,{...send,mobile:other});
 assert.deepEqual(sent,[cell,cell]);assert(!repeat.recovery);
 time+=61000;
 const again=await act(repeat,{...send,mobile:other});
 assert.equal((await act(repeat,valid)).status,'restart_required');assert.equal(sent.at(-1),cell);
 const replace=await act(again,{...valid,action:'replace'});
 assert.equal(replace.status,'choose');assert(!replace.token);
 time+=61000;
 const changing=await act(replace,{...send,mobile:other});
 assert.equal(await mfa.session(verified.token),u.id);
 const changed=await act(changing,valid);
 await assert.rejects(mfa.session(verified.token));assert.equal(await mfa.session(changed.token),u.id);
 assert.equal((await begin()).last4,'0124');
 const recover=await act(await begin(),{recover:true,code:changing.recovery});
 assert.equal(recover.status,'choose');
 const app=await act(recover,{action:'app'});assert(app.manualKey&&!app.token);
 time+=61000;offline=true;
 assert.equal((await act(await begin(),send)).status,'retry');offline=false;
 console.log('PASS stored destination only, resends, replacement and revocation, recovery and service failure');
 const first=await own.begin('owner',{verifiedHash:'fixture',remember:true});
 const method=await act(first,{code:mail},own);
 const second=await act(method,send,own);
 const result=await act(second,valid,own);
 assert.equal(result.adminCookie.seconds,2592000);
 assert.equal((await own.session(result.adminCookie.token)).email,admin.email);
 await assert.rejects(mfa.session(result.adminCookie.token));await assert.rejects(own.session(changed.token));
 assert.equal((await own.begin('owner',{verifiedHash:'fixture'})).status,'text');
 console.log('PASS distinct admin and provider factors, admin SMS and verified cookie');
 // Disposable keys only. Recreate each service against the same saved factors.
 const restoredKey=Buffer.from(opts.keyBase64,'base64').toString('base64');
 const unrelatedKey=crypto.randomBytes(32).toString('base64');
 time+=61*60000; // Prior delivery tests used the full five-text hourly allowance.
 for(const [settings,id,phone] of [[opts,u.id,other],[adminOpts,admin.id,cell]]){
   const login=service=>service.begin(id,{verifiedHash:'fixture'});
   await assert.rejects(login(make({...settings,keyBase64:unrelatedKey})));
   const restored=make({...settings,keyBase64:restoredKey});
   const prompt=await login(restored);
   assert.equal(prompt.status,'text');
   assert.equal(prompt.last4,phone.slice(-4));
   const delivery=await act(prompt,{action:'send'},restored);
   assert.equal(delivery.status,'sms');
   assert.equal(sent.at(-1),phone);
   const signedIn=await act(delivery,valid,restored);
   assert(signedIn.ok);
   if(settings.admin)assert.equal((await restored.session(signedIn.adminCookie.token)).email,admin.email);
   else assert.equal(await restored.session(signedIn.token),u.id);
 }
 console.log('PASS both existing factors reject an unrelated key and work after restoring the original test key');
})().catch(e=>{console.error(e.name,e.code,e.stack.split('\n').filter(x=>x.includes(' at ')).slice(-4));process.exitCode=1;}).finally(()=>db.$disconnect());
