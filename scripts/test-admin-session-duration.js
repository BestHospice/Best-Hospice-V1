const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const jwt = require('jsonwebtoken');
const source = fs.readFileSync('server.js', 'utf8');
const ctx = vm.createContext({
  jwt, process: { env: { NODE_ENV: 'production' } }, console,
  ADMIN_SESSION_COOKIE: 'test_admin', ADMIN_SESSION_SECRET: 'test-only-secret',
  ADMIN_CREDENTIALS_READY: true, ADMIN_LOGIN_EMAIL: 'admin@example.invalid',
  ADMIN_PASSWORD_HASH: 'test', ADMIN_LOGIN_FAILED_LIMIT: 5,
  getAdminFailedLoginCount: async () => 0,
  recordAdminFailedLogin: async () => {}, bcrypt: { compare: async p => p === 'valid' }
});
vm.runInContext(source.slice(source.indexOf('function setAdminSessionCookie('), source.indexOf('function clearAdminSessionCookie(')) + '\n' + source.slice(source.indexOf('async function handleAdminLogin('), source.indexOf("app.post('/api/admin/login'")), ctx);
(async () => {
  for (const [rememberDevice, seconds] of [[undefined,43200],[false,43200],['false',43200],['on',43200],[true,2592000],['true',2592000]]) {
    let cookie;
    const res = { setHeader: (_, v) => cookie=v, json: v => v, status: () => res, redirect: v => v };
    await ctx.handleAdminLogin({body:{email:'admin@example.invalid',password:'valid',rememberDevice}},res);
    assert(cookie.includes(`Max-Age=${seconds}`));
    for (const flag of ['HttpOnly','Secure','SameSite=Lax']) assert(cookie.includes(flag));
    const token=decodeURIComponent(cookie.split(';')[0].split('=')[1]);
    const payload=jwt.verify(token,'test-only-secret');
    assert.equal(payload.exp-payload.iat, seconds);
    assert.throws(()=>jwt.verify(token,'test-only-secret',{clockTimestamp:payload.exp+1}));
    jwt.verify(token,'test-only-secret',{clockTimestamp:payload.exp-1});
  }
  let issued=false;
  const res={setHeader:()=>issued=true,status:()=>res,json: v=>v};
  await ctx.handleAdminLogin({body:{email:'admin@example.invalid',password:'wrong',rememberDevice:true}},res);
  assert.equal(issued,false);
  console.log('PASS: default/opt-in lifetimes, strict values, cookie protections, token expiration and invalid-password rejection.');
})();
