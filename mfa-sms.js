'use strict';

// Isolated from the referral channel. Only an explicitly supplied number may
// receive login texts, never a phone number inferred from a listing.
function normalizeMobile(value) {
  if (typeof value !== 'string' || value.length > 32 || !/^\+?[0-9 .()-]+$/.test(value.trim())) return null;
  const digits = value.replace(/\D/g,'').replace(/^1(?=\d{10}$)/,'');
  if (!/^[2-9]\d\d[2-9]\d{6}$/.test(digits)) return null;
  return '+1'+digits;
}
function verificationService(env=process.env, twilio=require('twilio')) {
  const {TWILIO_ACCOUNT_SID:account,TWILIO_AUTH_TOKEN:auth,TWILIO_VERIFY_SERVICE_SID:sid} = env;
  if (!account || !auth || !/^VA[a-f0-9]{32}$/i.test(sid || '')) return null;
  const service=twilio(account,auth,{timeout:4500,autoRetry:false}).verify.v2.services(sid);
  const same=(v,phone)=>v.serviceSid===sid && v.to===phone && v.channel==='sms';
  return {
    async start(phone) {
      const v=await service.verifications.create({to:phone,channel:'sms'});
      if (!same(v,phone) || !/^VE[a-f0-9]{32}$/i.test(v.sid) || v.status!=='pending') throw Error('Text unavailable');
      return v.sid;
    },
    async check(phone,verificationSid,code) {
      const v=await service.verificationChecks.create({verificationSid,code});
      return same(v,phone) && v.sid===verificationSid && v.status==='approved' && v.valid===true;
    }
  };
}
module.exports={normalizeMobile,verificationService};
