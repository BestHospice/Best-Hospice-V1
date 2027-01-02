'use strict';
// The challenge, mobile and recovery code live only on this sign-in page.
window.signInSteps = ({request,enter,leave,success,admin=false}) => {
  const el = id => document.getElementById(id);
  const form=el('mfa');
  form.innerHTML=`
    <div class="mfa-step" id="mfa-step"></div>
    <h2 id="mfa-heading" tabindex="-1"></h2>
    <p class="hint" id="mfa-instructions"></p>
    <div id="mfa-mobile" hidden>
      <label for="mfa-number">Your personal or work cell</label>
      <input type="tel" id="mfa-number" autocomplete="tel" inputmode="tel" placeholder="(555) 555-0123" maxlength="32">
      <label class="mfa-check"><input type="checkbox" id="mfa-consent"><span>I control this cell and agree to receive Best Hospice sign-in codes by text. Message and data rates may apply.</span></label>
      <p class="hint">Texts are for sign-in only. Message frequency varies. Reply STOP to opt out or HELP for help. <a href="/privacy.html" target="_blank" rel="noopener">Privacy</a> · <a href="/terms.html" target="_blank" rel="noopener">Terms</a></p>
    </div>
    <div id="mfa-pair" hidden>
      <img id="mfa-qr" width="176" height="176" alt="Authenticator setup QR code. A manual key is available below.">
      <details id="mfa-key">
        <summary>On your phone? Use a setup key</summary>
        <p class="hint">In your authenticator, add an account, enter this key and select time-based codes.</p>
        <code id="mfa-secret"></code>
      </details>
    </div>
    <div class="recovery" id="mfa-rescue" hidden>
      <strong>Save your recovery code</strong>
      <p class="hint">Keep this separate from your phone. With your password, it lets you replace a lost phone or authenticator.</p>
      <code id="mfa-backup"></code>
      <label class="mfa-check"><input type="checkbox" id="mfa-saved"> I saved my recovery code</label>
    </div>
    <div id="mfa-entry">
      <label for="mfa-code" id="mfa-label">Verification code</label>
      <input id="mfa-code" type="text" inputmode="numeric" autocomplete="one-time-code" aria-describedby="mfa-instructions mfa-status">
    </div>
    <label id="mfa-change" class="mfa-check" hidden><input type="checkbox" id="mfa-replace"> Change my cell or authenticator after verification</label>
    <div class="status" id="mfa-status" role="status"></div>
    <button type="submit" class="primary" id="mfa-submit">Verify and sign in</button>
    <button type="button" class="link" id="mfa-app" hidden>Use an authenticator app instead</button>
    <button type="button" class="link" id="mfa-resend" hidden>Resend text</button>
    <div class="row">
      <button type="button" class="link" id="mfa-back">Start over</button>
      <button type="button" class="link" id="mfa-recover" hidden>Use recovery code</button>
    </div>`;
  const code=el('mfa-code'),number=el('mfa-number'),notice=el('mfa-status');
  let current, recovering=false, busy=false, timer;
  function reset() {
    clearInterval(timer);current=null;recovering=false;form.reset();form.hidden=true;
    el('mfa-qr').removeAttribute('src');
    el('mfa-key').open=false;
    el('mfa-secret').textContent=el('mfa-backup').textContent=notice.textContent='';
  }
  function restart(message='') { reset();leave(message); }
  function render() {
    const d=current,mode=recovering?'recovery':d.status;
    const email=mode==='email', choose=mode==='choose', text=mode==='text', sms=mode==='sms', app=mode==='setup';
    const canChange=mode==='verify'||(sms&&!d.recovery);
    const label={
      email:['Check your work email','Enter the setup code we emailed you. It expires in 10 minutes. Check spam if it’s missing.','Email setup code'],
      choose:['Add your cell number',admin?'Use a cell only you control. For stronger protection against SIM swaps, choose the authenticator app below.':'Use a US cell only you control. Shared front desk numbers won’t work. This stays separate from your office listing and referral alerts.'],
      text:['Verify your sign-in','Send a six-digit sign-in code to your cell ending in '+d.last4+'.'],
      sms:['Check your texts','Enter the six-digit code sent to your cell ending in '+d.last4+'. Finish within five minutes.','Text message code'],
      setup:['Connect your authenticator','In Google Authenticator, Microsoft Authenticator or another compatible app, add an account and scan this QR code within 10 minutes.','Authenticator code'],
      verify:['Enter your six-digit code','Open your authenticator app and enter the current Best Hospice code within five minutes.','Authenticator code'],
      recovery:['Replace your sign-in method','Enter your saved recovery code. After you confirm a new method, your old one and previous sessions will stop working.','Recovery code']
    }[mode];
    el('mfa-step').textContent=choose||app?'Account setup':'Two-step verification';
    el('mfa-heading').textContent=label[0];
    el('mfa-instructions').textContent=label[1];
    el('mfa-label').textContent=label[2]||'';
    el('mfa-mobile').hidden=el('mfa-app').hidden=!choose;
    number.required=el('mfa-consent').required=choose;
    el('mfa-pair').hidden=!app;
    if (app) {el('mfa-qr').src=d.qr;el('mfa-secret').textContent=d.manualKey;}
    el('mfa-rescue').hidden=!d.recovery;
    el('mfa-backup').textContent=d.recovery||'';
    el('mfa-saved').required=!!d.recovery;
    code.value='';code.required=!(choose||text);
    el('mfa-entry').hidden=!code.required;
    code.inputMode=recovering?'text':'numeric';
    code.maxLength=recovering?48:6;
    code.autocomplete=recovering?'off':'one-time-code';
    code.pattern=recovering?'[A-Fa-f0-9 \\-]{32,48}':'[0-9]{6}';
    el('mfa-change').hidden=!canChange;
    el('mfa-replace').checked=false;
    el('mfa-submit').textContent=email||recovering?'Continue':choose||text?'Text me a code':'Verify and sign in';
    el('mfa-recover').hidden=!(recovering||canChange||text);
    el('mfa-recover').textContent=recovering?'Go back':'Use recovery code';
    const resend=el('mfa-resend');
    resend.hidden=!sms;clearInterval(timer);
    if(sms) {
      const refresh=()=>{
        const remaining=Math.max(0,Math.ceil((d.resendAt-Date.now())/1000));
        resend.disabled=busy||remaining>0;
        resend.textContent=remaining?'Resend in '+remaining+'s':'Resend text';
      };
      refresh();timer=setInterval(refresh,1000);
    }
    notice.textContent='';form.hidden=false;
    (choose||text||app||d.recovery?el('mfa-heading'):code).focus();
  }
  function show(data) {
    if (!data.challenge || !['email','choose','text','sms','setup','verify'].includes(data.status)) throw Error('Refresh the page and sign in again.');
    reset();enter();current={...data,resendAt:Date.now()+60000};render();
  }
  async function submit(action) {
    if (busy||!current) return;
    const before=current;
    busy=true;
    for (const btn of form.querySelectorAll('button')) btn.disabled=true;
    code.readOnly=number.readOnly=true;
    notice.textContent=action==='send'?'Requesting text…':'Verifying…';
    try {
      const body={challenge:before.challenge,action};
      if (action==='send'&&before.status==='choose') { body.mobile=number.value;body.consent=el('mfa-consent').checked; }
      if (!['app','send'].includes(action)) {body.code=code.value.trim();body.recover=recovering;}
      const data=await request(body);
      if (current!==before) return;
      if (data.challenge) {
        if (data.status==='sms'&&before.status==='sms') data.recovery=before.recovery;
        show(data);
      } else {
        await success(data);
        reset();
      }
    } catch(err) {
      if (current!==before) return;
      if (!['invalid_code','retry'].includes(err.status)) return restart(err.http?err.message:'Please check your connection and sign in again.');
      notice.textContent=err.message;code.value='';
      if (code.required) code.focus();
    } finally {
      busy=false;
      for (const btn of form.querySelectorAll('button')) btn.disabled=false;
      if (current?.status==='sms') el('mfa-resend').disabled=current.resendAt>Date.now();
      code.readOnly=number.readOnly=false;
    }
  }
  form.onsubmit=event=>{
    event.preventDefault();
    submit(!recovering&&['text','choose'].includes(current?.status)?'send':el('mfa-replace').checked?'replace':'check');
  };
  el('mfa-back').onclick=()=>restart();
  el('mfa-recover').onclick=()=>{recovering=!recovering;render();};
  el('mfa-app').onclick=()=>submit('app');
  el('mfa-resend').onclick=()=>submit('send');
  el('mfa-replace').onchange=()=>{ el('mfa-submit').textContent=el('mfa-replace').checked?'Verify and change method':'Verify and sign in'; };
  window.addEventListener('pagehide',()=>{if(current)restart('Please sign in again.');});
  return show;
};
