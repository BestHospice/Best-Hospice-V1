// Exercise the actual transport builders with an in-memory SendGrid substitute.
const assert = require('node:assert/strict');
const fs = require('fs');
const vm = require('vm');
const moduleMock = {exports:{}};
const saved = [];
const mock = {setApiKey(){}, async send(m){saved.push(m);return [{headers:{'x-message-id':'test'}}]}};
vm.runInNewContext(fs.readFileSync('email.js','utf8'), {
  module:moduleMock, require:name=>{assert.equal(name,'@sendgrid/mail');return mock},
  process:{env:{SENDGRID_API_KEY:'fake',SENDGRID_FROM_EMAIL:'example@example.invalid'}}
});
const api=moduleMock.exports;
const values={providers:[{id:'office',emails:['team@example.invalid']}],
  clientName:'Private Name',clientZip:'96813',clientPhone:'2025550134',clientEmail:'test@private.invalid',
  notes:'private-notes',patientName:'private',patientZip:'96813',urgency:'private',
  additionalNotes:'private',requestSubmittedBy:'private',funding:'private',careType:'private',
  lead:{zip:'96813',clientEmail:'private'},statusLinks:[{url:'https://private.invalid',label:'private'}]};
(async()=>{
  await api.sendProviderNotifications(values);
  await api.sendProviderNotifications({...values,notificationType:'details'});
  await api.sendLeadStatusNudgeEmail(values);
  await api.sendDischargeReferralNotifications(values);
  assert.equal(saved.length,4);
  for(const m of saved){
    assert.doesNotMatch(JSON.stringify(m),/private|96813|2025550134|token=|leadId|lead-status/i);
    assert.equal(m.trackingSettings.clickTracking.enable,false);
    assert.equal(m.trackingSettings.openTracking.enable,false);
    for(const body of [m.html,m.text]){
      assert.match(body,/Sign in/);assert.match(body,/Lead Analytics/);assert.match(body,/Create account/);assert.match(body,/authenticator app/);
      if (m === saved[0] || m === saved[1]) {
        assert.match(body,/All dates/);
        assert.match(body,/Request details/);
        assert.match(body,/Client Status.*Contacted.*saves automatically/);
      }
      assert.match(body,/https:\/\/www\.besthospice\.com\/provider-dashboard.html\?next=leads/);
    }
  }
  console.log('PASS: provider emails, updates, reminders, monitor copies and discharge alerts have no request data or status links');
})().catch(e=>{console.error(e);process.exitCode=1});
