'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto'),jwt=require('jsonwebtoken');
const otp=require('otpauth');
const source=fs.readFileSync('server.js','utf8');
const region=(a,b)=>source.slice(source.indexOf(a),source.indexOf(b,source.indexOf(a)));
const admin={id:'owner',email:'admin@example.invalid',passwordHash:'fixture'};
const signingKey=crypto.randomBytes(32).toString('hex');
let now=Date.now(),mail,row={userId:'owner',state:{}};
const db={
  $executeRawUnsafe:async()=>{},
  $transaction:async fn=>fn(db),
  $executeRaw:async ([q],json,challengeHash)=>{if(q.includes('UPDATE'))row={...row,state:JSON.parse(json),challengeHash};},
  $queryRaw:async([q],value)=>{
    if(q.includes('AS version'))return [{version:row.state.version}];
    return q.includes('WHERE "challengeHash"')&&value!==row.challengeHash?[]:[row];
  }
};
const adminMfa=require('../provider-mfa')({admin,prisma:db,signingKey,keyBase64:crypto.randomBytes(32).toString('base64'),
  now:()=>now,sendCode:async(to,code)=>{assert.equal(to,admin.email);mail=code;}});
const routes={};
new Function('app','process','ADMIN_SESSION_COOKIE','ADMIN_CREDENTIALS_READY','ADMIN_PASSWORD_HASH','ADMIN_LOGIN_EMAIL','getAdminFailedLoginCount','ADMIN_LOGIN_FAILED_LIMIT','recordAdminFailedLogin','bcrypt','adminMfa','adminIdentity',
  region('function setAdminSessionCookie(', 'function clearAdminSessionCookie(')+
  region('async function handleAdminLogin(', "app.post('/api/admin/logout'"))(
    {post:(path,fn)=>routes[path]=fn},{env:{NODE_ENV:'production'}},'test_admin',true,admin.passwordHash,admin.email,
    async()=>0,5,async()=>{},{compare:async p=>p==='valid'},adminMfa,admin);
async function request(path,body){
 const res={status(n){this.code=n;return this;},set(){},setHeader(k,v){this[k]=v;},json(data){this.data=data;},redirect(n){this.code=n;}};
 await routes[path]({body},res);assert(!res.data?.token&&!res.data?.adminCookie);return res;
}
const login=(rememberDevice,password='valid')=>request('/api/admin/login',{email:admin.email,password,rememberDevice});
const verify=(d,code)=>request('/api/admin/mfa',{challenge:d.challenge,code,rememberDevice:true});
(async()=>{
 let secret;
 assert.equal((await request('/admin/login',{})).code,303);
 assert(!(await login(true,'wrong'))['Set-Cookie']);
 await assert.rejects(adminMfa.session(jwt.sign({type:'admin_session',email:admin.email},signingKey)));
 for(const [remember,seconds] of [[undefined,43200],[false,43200],['false',43200],['on',43200],[true,2592000],['true',2592000]]) {
   now+=60000;
   const start=await login(remember);assert(!start['Set-Cookie']);let d=start.data;
   if(!secret){
     assert.equal(d.status,'email');const setup=await verify(d,mail);
     assert(!setup['Set-Cookie']);d=setup.data;secret=d.manualKey;
   }else assert.equal(d.status,'verify');
   assert(!(await verify(d,'bad'))['Set-Cookie']);
   const code=new otp.TOTP({secret}).generate({timestamp:now});
   const cookie=(await verify(d,code))['Set-Cookie'];
   assert(cookie.includes('Max-Age='+seconds));
   for(const flag of ['HttpOnly','Secure','SameSite=Lax'])assert(cookie.includes(flag));
   assert(!cookie.includes('Domain='));
   const token=decodeURIComponent(cookie.split(';')[0].split('=')[1]);
   const payload=jwt.verify(token,signingKey);
   assert.equal(payload.exp-payload.iat,seconds);
   assert.throws(()=>jwt.verify(token,signingKey,{clockTimestamp:payload.exp+1}));
   jwt.verify(token,signingKey,{clockTimestamp:payload.exp-1});
   assert.equal((await adminMfa.session(token)).email,admin.email);
   assert(!(await verify(d,code))['Set-Cookie']);
 }
 const allowed=new Function(region('function getAdminSession(', 'const TURNSTILE_SECRET_KEY')+';return hasAdminAccess;')();
 assert.equal(allowed({headers:{'x-admin-token':'fixture'}}),false);
 console.log('PASS admin MFA, legacy denial, session lifetimes, cookie protections, OTP replay and wrong password');
})().catch(e=>{console.error(e.name,e.stack.split('\n').filter(s=>s.includes(' at ')));process.exitCode=1;});
