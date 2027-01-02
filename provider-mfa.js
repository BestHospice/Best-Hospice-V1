'use strict';

const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');
const OTPAuth = require('otpauth');
const QRCode = require('qrcode');

const {normalizeMobile} = require('./mfa-sms');
const {roleInbox,personalLoginMessage}=require('./provider-dashboard-access');
const minute = 60000;
const random = () => crypto.randomBytes(32).toString('hex');
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
const matches = (a,b) => typeof a === 'string' && /^[a-f0-9]{64}$/.test(a)
  && crypto.timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
const expired = () => ({ http:401, status:'restart_required', error:'Verification expired. Sign in again.' });
const blocked = () => ({ http:429, status:'restart_required', error:'Too many attempts. Wait 15 minutes before signing in again.' });
const unavailable = () => ({ status:'restart_required', error:'Secure sign-in is unavailable. Try again later or contact support.' });

// Only a hash of the browser challenge is stored. One pending challenge per user.
// Keep factor data separate from the ORM user returned by existing queries.
module.exports = function providerMfa({ prisma, signingKey, keyBase64, sendCode, sms, admin, now = Date.now }) {
  const audience = admin ? 'besthospice-admin-mfa-v1' : 'besthospice-provider-mfa-v1';
  const enrollment = sms ? 'choose' : 'setup';
  const table = admin ? '20261231180000_admin_mfa' : '20261231170000_provider_mfa';
  const ttl = mode => ['verify','text','sms'].includes(mode) ? 5 : 10;
  const key = Buffer.from(keyBase64 || '', 'base64');
  const ready = key.length === 32 && key.toString('base64') === keyBase64 && keyBase64 !== signingKey;
  let init;
  function ensure() {
    if (!ready) throw new Error('Provider MFA requires an independent 32-byte base64 key');
    // Use the same fixed, idempotent SQL as migrate deploy. No request data.
    const file = require('node:path').join(__dirname,'prisma/migrations',table,'migration.sql');
    return init ||= prisma.$executeRawUnsafe(require('node:fs').readFileSync(file,'utf8'))
      .catch(e => { init = null; throw e; });
  }
  const mac = (...fields) => crypto.createHmac('sha256',signingKey).update(JSON.stringify(['mfa-v1',...fields])).digest('hex');
  // The random 128-bit rescue code remains usable across JWT signing-key rotations.
  const recoveryCheck = (id,code) => digest(JSON.stringify(['recovery-v1',id,code]));
  const binding = u => mac('binding',u.id,u.email,u.passwordHash);
  const stamp = (u,version) => mac('session',binding(u),version);
  function seal(secret, id) {
    const iv = crypto.randomBytes(12);
    const enc = crypto.createCipheriv('aes-256-gcm', key, iv);
    enc.setAAD(Buffer.from(audience+':'+id));
    return Buffer.concat([iv,enc.update(secret,'utf8'),enc.final(),enc.getAuthTag()]).toString('base64');
  }
  function open(box, id) {
    const blob = Buffer.from(box,'base64');
    const dec = crypto.createDecipheriv('aes-256-gcm',key,blob.subarray(0,12));
    dec.setAAD(Buffer.from(audience+':'+id));
    dec.setAuthTag(blob.subarray(-16));
    return Buffer.concat([dec.update(blob.subarray(12,-16)),dec.final()]).toString('utf8');
  }
  const authenticator = (email, secret) => new OTPAuth.TOTP({
    issuer:admin ? 'Best Hospice Admin' : 'Best Hospice', label:email, digits:6, period:30, algorithm:'SHA1', secret
  });
  async function save(tx, id, state, hash = null) {
    const json = JSON.stringify(state);
    if (admin) return tx.$executeRaw`UPDATE "AdminMfa" SET state=${json}::jsonb, "challengeHash"=${hash} WHERE "userId"=${id}`;
    await tx.$executeRaw`UPDATE "ProviderMfa" SET state=${json}::jsonb, "challengeHash"=${hash} WHERE "userId"=${id}`;
  }
  async function issue(tx, u, state, mode, location, time, remember = state.pending?.remember || false) {
    const challenge = random();
    const pending = { mode, location, remember, binding:binding(u), expires:time + ttl(mode)*minute };
    const result = { status:mode, challenge };
    if (mode === 'text') result.last4 = open(state.phone,u.id).slice(-4);
    if (mode === 'email') {
      const code = String(crypto.randomInt(1000000)).padStart(6,'0');
      state.lastMail = time;
      pending.code = mac('bootstrap',challenge,code);
      result.delivery = { email:u.email, code };
    }
    if (mode === 'setup') {
      const secret = new OTPAuth.Secret({size:20}).base32;
      const recovery = crypto.randomBytes(16).toString('hex').toUpperCase();
      pending.secret = seal(secret,u.id);
      pending.recovery = recoveryCheck(u.id,recovery);
      result.manualKey = secret;
      result.recovery = recovery.match(/.{4}/g).join('-');
      result.uri = authenticator(u.email,secret).toString();
    }
    state.pending = pending;
    await save(tx,u.id,state,digest(challenge));
    return result;
  }
  // Caller must supply the account just created after email confirmation, or
  // the exact password hash verified by bcrypt. No browser-supplied flags.
  async function begin(id, { verifiedHash, justEnrolled = false, location = null, remember = false } = {}) {
    await ensure();
    const result = await prisma.$transaction(async tx => {
      if (admin) {
        if (id!==admin.id || justEnrolled) return expired();
        await tx.$executeRaw`INSERT INTO "AdminMfa" ("userId") VALUES (${id}) ON CONFLICT DO NOTHING`;
      } else {
        await tx.$executeRaw`INSERT INTO "ProviderMfa" ("userId") VALUES (${id}) ON CONFLICT DO NOTHING`;
      }
      const [{state}] = admin
        ? await tx.$queryRaw`SELECT state FROM "AdminMfa" WHERE "userId"=${id} FOR UPDATE`
        : await tx.$queryRaw`SELECT state FROM "ProviderMfa" WHERE "userId"=${id} FOR UPDATE`;
      const u = admin || await tx.providerUser.findUnique({where:{id}});
      if (!u || (justEnrolled ? !u.emailVerifiedAt || state.version : !verifiedHash || verifiedHash !== u.passwordHash)) return expired();
      if (!admin && roleInbox(u.email)) return {http:403,status:'restart_required',error:personalLoginMessage};
      const time = now();
      if (state.lockedUntil > time) return blocked();
      const mode = state.phone ? 'text' : state.secret ? 'verify' : justEnrolled ? enrollment : 'email';
      if (mode === 'email' && state.lastMail > time-minute) {
        return {http:429,status:'restart_required',error:'A setup email was recently requested. Wait one minute and sign in again.'};
      }
      return issue(tx,u,state,mode,location,time,remember);
    });
    if (result.delivery) {
      const {email,code} = result.delivery;
      delete result.delivery;
      await sendCode(email,code);
    }
    return result;
  }

  async function finish(input) {
    const {challenge,code='',recover,action} = input || {};
    if (typeof challenge !== 'string' || !/^[a-f0-9]{64}$/.test(challenge) || typeof code !== 'string' || code.length>64) return expired();
    await ensure();
    return prisma.$transaction(async tx => {
      const hash = digest(challenge);
      const [row] = admin
        ? await tx.$queryRaw`SELECT "userId",state FROM "AdminMfa" WHERE "challengeHash"=${hash} FOR UPDATE`
        : await tx.$queryRaw`SELECT "userId",state FROM "ProviderMfa" WHERE "challengeHash"=${hash} FOR UPDATE`;
      if (!row) return expired();
      const {userId:id,state} = row, p = state.pending, time = now();
      if (state.lockedUntil > time) return blocked();
      const u = admin || await tx.providerUser.findUnique({where:{id},include:{links:{
        orderBy:{createdAt:'asc'},include:{provider:{select:{phone:true}}}
      }}});
      if (!p || !u || (!admin && roleInbox(u.email)) || u.id!==id || p.expires<=time || !matches(p.binding,binding(u))) {
        delete state.pending;
        await save(tx,id,state);
        return expired();
      }
      async function miss() {
        state.failures = (state.failures || []).filter(t=>t>time-15*minute).concat(time);
        if (state.failures.length>=5) {
          state.lockedUntil=time+15*minute;
          delete state.pending;
          await save(tx,id,state);
          return blocked();
        }
        await save(tx,id,state,hash);
        return {http:401,status:'invalid_code',error:'That code didn’t work. Check it and try a fresh code.'};
      }
      if (p.mode === 'email') {
        if (!matches(p.code,mac('bootstrap',challenge,code))) return miss();
        // Some pre-enrollment accounts have no verification timestamp. Only a
        // successful mailbox challenge can establish it, never the password.
        if (!admin && !u.emailVerifiedAt) {
          const verified = await tx.providerUser.updateMany({
            where:{id, email:u.email, passwordHash:u.passwordHash, emailVerifiedAt:null},
            data:{emailVerifiedAt:new Date(time)}
          });
          if (verified.count !== 1) return expired();
        }
        return issue(tx,u,state,enrollment,p.location,time);
      }
      if (recover === true && ['verify','text','sms'].includes(p.mode) && !p.recovery) {
        const cleaned = code.toUpperCase().replace(/[ -]/g,'');
        if (!matches(state.recovery,recoveryCheck(id,cleaned))) return miss();
        return issue(tx,u,state,enrollment,p.location,time);
      }
      if (p.mode==='choose' && action==='app') return issue(tx,u,state,'setup',p.location,time);
      if (action==='send' && ['choose','text','sms'].includes(p.mode)) {
        const retry = error => ({http:400,status:'retry',error});
        if (!sms) return retry('Text messages are unavailable. Try again later or use your recovery code.');
        const entering = p.mode==='choose';
        const phone = entering ? normalizeMobile(input.mobile) : open(p.phone || state.phone,id);
        if (entering && (!phone || input.consent!==true)) return retry('Enter your own US mobile number and confirm that you can receive sign-in texts.');
        if (u.links?.some(l=>normalizeMobile(l.provider.phone)===phone)) {
          return retry('This is a listed office number. Use an individual cell number or your authenticator app.');
        }
        const recent=(state.texts || []).filter(t=>t>time-60*minute);
        if (recent.length>=5 || recent.some(t=>t>time-minute)) {
          return retry('Wait at least one minute between texts. Limit of five per hour.');
        }
        // The destination comes from the pending or registered factor on every
        // resend and sign-in. Only initial enrollment can set a new number.
        state.texts=recent.concat(time);
        let sid;
        try { sid=await sms.start(phone); } catch (_) {
          await save(tx,id,state,hash);
          return retry('We could not send a code. Check your number and wait a minute before trying again.');
        }
        const next=random(), result={status:'sms',last4:phone.slice(-4),challenge:next};
        if (entering) {
          p.phone=seal(phone,id);
          p.consentedAt=time;
          const recovery=crypto.randomBytes(16).toString('hex').toUpperCase();
          p.recovery=recoveryCheck(id,recovery);
          result.recovery=recovery.match(/.{4}/g).join('-');
        }
        p.mode='sms';p.sid=sid;
        p.expires=Math.min(p.expires,time+5*minute);
        await save(tx,id,state,digest(next));
        return result;
      }
      if (!['setup','verify','sms'].includes(p.mode)) return expired();
      if (!/^\d{6}$/.test(code)) return miss();
      if (p.mode==='sms') {
        if (!sms) return expired();
        const phone=open(p.phone || state.phone,id);
        if (u.links?.some(l=>normalizeMobile(l.provider.phone)===phone)) return expired();
        let valid;
        try { valid=await sms.check(phone,p.sid,code); }
        catch (_) { return expired(); }
        if (!valid) return miss();
        if (p.phone) {
          state.phone=p.phone;state.consentedAt=p.consentedAt;state.verifiedAt=time;
          delete state.secret;delete state.lastStep;
        }
      } else {
        const setup = p.mode === 'setup';
        const secret = open(setup ? p.secret : state.secret,id);
        const delta = authenticator(u.email,secret).validate({token:code,timestamp:time,window:1});
        if (delta === null) return miss();
        const step = Math.floor(time/30000)+delta;
        if (!setup && step<=state.lastStep) return miss();
        if (setup) {
          state.secret=p.secret;
          delete state.phone;delete state.consentedAt;delete state.verifiedAt;
        }
        state.lastStep=step;
      }
      if (p.expires<=now()) return expired();
      state.failures=[];
      if (p.recovery) Object.assign(state,{recovery:p.recovery,version:random()});
      if (!p.recovery && action==='replace') {
        return issue(tx,u,state,enrollment,p.location,time);
      }
      delete state.pending;
      await save(tx,id,state);
      if (admin) {
        const seconds=p.remember===true ? 30*86400 : 12*3600;
        const token=jwt.sign({sub:id,stamp:stamp(u,state.version)},signingKey,{audience,algorithm:'HS256',expiresIn:seconds});
        return {ok:true,adminCookie:{token,seconds}};
      }
      const ids = u.links.map(l=>l.providerId);
      if (p.location && !ids.includes(p.location)) return expired();
      const active = p.location || (ids.includes(u.activeProviderId) ? u.activeProviderId : ids[0]);
      if (active && active!==u.activeProviderId) await tx.providerUser.update({where:{id},data:{activeProviderId:active}});
      const token = jwt.sign({sub:id,stamp:stamp(u,state.version)},signingKey,{audience,algorithm:'HS256',expiresIn:'8h'});
      return {ok:true,token,locationCount:ids.length,needsVerification:!ids.length};
    }, {timeout:10000});
  }
  async function session(token) {
    const claim = jwt.verify(token,signingKey,{audience,algorithms:['HS256'],maxAge:admin ? '30d' : '8h'});
    if (!claim.sub || typeof claim.sub !== 'string' || !claim.stamp) throw new Error('Sign in again');
    await ensure();
    if (admin) {
      if (claim.sub!==admin.id) throw Error('Sign in again');
      const [row]=await prisma.$queryRaw`SELECT state->>'version' AS version FROM "AdminMfa" WHERE "userId"=${admin.id}`;
      if (!row?.version || !matches(claim.stamp,stamp(admin,row.version))) throw Error('Sign in again');
      return {type:'admin_session',email:admin.email};
    }
    const [u] = await prisma.$queryRaw`SELECT u.id,u.email,u."passwordHash", m.state->>'version' AS version
      FROM "ProviderUser" u JOIN "ProviderMfa" m ON m."userId"=u.id WHERE u.id=${claim.sub}`;
    if (!u?.version || roleInbox(u.email) || !matches(claim.stamp,stamp(u,u.version))) throw new Error('Sign in again');
    return u.id;
  }
  async function respond(res, action, setCookie) {
    res.set('Cache-Control','private, no-store');
    try {
      const {http=200,uri,adminCookie,...result} = await action();
      if (adminCookie && admin) setCookie(res,adminCookie.token,adminCookie.seconds);
      if (uri) result.qr = await QRCode.toDataURL(uri,{width:240,margin:4,errorCorrectionLevel:'M'});
      return res.status(http).json(result);
    } catch (_) { return res.status(503).json(unavailable()); }
  }
  return { begin, finish, respond, session, ensure, ready };
};
