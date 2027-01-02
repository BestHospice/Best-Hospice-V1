const sgMail = require('@sendgrid/mail');

function emailEnabled() {
  return Boolean(process.env.SENDGRID_API_KEY && process.env.SENDGRID_FROM_EMAIL);
}

function initSendGrid() {
  if (!emailEnabled()) return false;
  sgMail.setApiKey(process.env.SENDGRID_API_KEY);
  return true;
}

function toDisplay(value, fallback = 'Not provided') {
  return String(value || '').trim() || fallback;
}

function parseSendGridError(error) {
  const bodyErrors = error?.response?.body?.errors;
  const bodyMessage = Array.isArray(bodyErrors) && bodyErrors.length
    ? String(bodyErrors.map((e) => e?.message).filter(Boolean).join(' | '))
    : '';
  const rawMessage = String(bodyMessage || error?.message || 'unknown error');
  const lower = rawMessage.toLowerCase();
  const permanentFailure =
    lower.includes('maximum credits exceeded') ||
    lower.includes('invalid api key') ||
    lower.includes('unauthorized') ||
    lower.includes('forbidden') ||
    lower.includes('account') && lower.includes('suspend') ||
    lower.includes('sender') && lower.includes('identity');
  return { message: rawMessage, permanentFailure };
}

function sharedSignatureBlock() {
  return `
  <p>We support care that acts quickly at <strong>Best Hospice and Home Health</strong>. We encourage you to reach out promptly!</p>
  <p>Thank you for being a valued member of <strong>Best Hospice and Home Health</strong> and for providing compassionate care during life’s most difficult moments.</p>
  <br />
  <p>Have a blessed day,<br />
  <strong>Best Hospice and Home Health Team</strong><br />
  <a href="mailto:admin@besthospice.com">admin@besthospice.com</a></p>
  <p style="font-style: italic; color:#555;">“Because your loved ones deserve the best, period.”</p>
`;
}

// Do not pass request data to the renderer. Old queued jobs can still contain it.
const dashboardUrl = 'https://www.besthospice.com/provider-dashboard.html?next=leads';
const noTracking = {
  clickTracking: { enable: false, enableText: false },
  openTracking: { enable: false },
  ganalytics: { enable: false }
};

function referralNotice(kind) {
  const [heading, instruction] = {
    initial: ['New request', 'Under Lead Analytics, select All dates. The most recently notified requests appear first. Open Request details to review the timing and any additional information.'],
    details: ['Updated request', 'Under Lead Analytics, select All dates. Check the most recently updated requests and open Request details for the additional information.'],
    reminder: ['Status review', 'Under Lead Analytics, select All dates. Review open requests and select the current status under Client Status.'],
    discharge: ['New discharge referral', 'Under Lead Analytics, open Discharge referrals to review the referral and planner contact information.']
  }[kind];
  const steps = [
    'Use your approved work email and password. New here? Choose Create account, find your location and verify your email.',
    'Verify with a text to your own cell or an authenticator app. On your first sign-in, follow the setup instructions and save your recovery code in a safe place.',
    'If you have several locations, open each relevant office to check its requests.',
    instruction,
    ...(['initial', 'details'].includes(kind) ? [
      'Under Client Status, select the current status. Choose Contacted once you have spoken with the family. Your selection saves automatically.'
    ] : [])
  ];
  const footer = 'Please keep personal information in the portal. Do not send patient details by email.';
  return {
    subject: 'Best Hospice | ' + heading,
    text: [heading, 'Sign in to your dashboard: ' + dashboardUrl, ...steps.map((s,i) => (i+1) + '. ' + s), footer, 'Best Hospice and Home Health'].join('\n\n'),
    html: `<div style="max-width:540px;margin:auto;font:16px/1.55 Arial,sans-serif;color:#173f37">
      <p>Best Hospice and Home Health</p><h2>${heading}</h2>
      <p><a style="display:inline-block;padding:12px 18px;color:white;background:#20594e;border-radius:10px" href="${dashboardUrl}">Sign in to your dashboard</a></p>
      <ol>${steps.map(s => '<li style="margin-bottom:10px">' + s + '</li>').join('')}</ol>
      <p style="font-size:14px">${footer}</p></div>`,
    trackingSettings: noTracking
  };
}

async function sendNotice(providers, kind) {
  if (!initSendGrid()) throw new Error('SendGrid not configured');
  const from = process.env.SENDGRID_FROM_EMAIL;
  const replyTo = process.env.SENDGRID_REPLY_TO || from;
  const monitor = String(process.env.LEAD_EMAIL_MONITOR || 'contact@besthospice.com').trim();
  const notice = referralNotice(kind);
  const results = [];
  for (const provider of providers || []) {
    const addresses = Array.isArray(provider.emails) ? provider.emails : [provider.email];
    for (const recipient of new Set(addresses.map(e => String(e || '').trim()).filter(Boolean))) {
      const msg = { to: recipient, from, replyTo, ...notice };
      if (monitor && monitor.toLowerCase() !== recipient.toLowerCase()) msg.bcc = monitor;
      try {
        const [resp] = await sgMail.send(msg);
        results.push({ email: recipient, providerId: provider.id, status: 'sent',
          messageId: resp?.headers?.['x-message-id'] || null, permanentFailure: false });
      } catch (error) {
        const { permanentFailure } = parseSendGridError(error);
        results.push({ email: recipient, providerId: provider.id, status: 'failed',
          error: 'Dashboard alert failed', permanentFailure });
      }
    }
  }
  return results;
}

function sendProviderNotifications({ providers, notificationType }) {
  return sendNotice(providers, notificationType === 'details' ? 'details' : 'initial');
}

function sendLeadStatusNudgeEmail({ providers }) {
  return sendNotice(providers, 'reminder');
}

function sendDischargeReferralNotifications({ providers }) {
  return sendNotice(providers, 'discharge');
}

function buildJobSeekerEmailHtml({ candidateName, candidatePhone, candidateEmail, zip, role, licensed, availability, timeline, experience, openToMultiple }) {
  return `
<div style="font-family: Arial, Helvetica, sans-serif; line-height: 1.6; color: #222;">
  <p>A caregiver in your service area is actively looking for work and has been matched with your organization.</p>
  <hr />
  <p><strong>CANDIDATE INFORMATION:</strong><br />
  Name: ${toDisplay(candidateName)}<br />
  Phone: ${toDisplay(candidatePhone)}<br />
  Email: ${toDisplay(candidateEmail)}<br />
  ZIP Code: ${toDisplay(zip)}<br />
  Role Sought: ${toDisplay(role)}<br />
  Availability: ${toDisplay(availability)}<br />
  Licensed / Certified: ${toDisplay(licensed)}<br />
  Prior Hospice / Home Care Experience: ${toDisplay(experience)}<br />
  Start Timeline: ${toDisplay(timeline)}<br />
  Open to Multiple Providers: ${toDisplay(openToMultiple)}</p>
  <p><strong>NEXT STEPS:</strong></p>
  <p>We recommend reaching out within 24 hours. Candidates are also matched with other providers, so prompt follow-up is important.</p>
  <p>You are receiving this because you have "Actively Hiring" enabled on your Best Hospice and Home Health provider profile. To disable these notifications, contact <a href="mailto:admin@besthospice.com">admin@besthospice.com</a> or toggle it off in your provider dashboard.</p>
  ${sharedSignatureBlock()}
  <hr />
  <p style="font-size:12px; color:#666;">This message contains confidential candidate information.</p>
</div>
`;
}

async function sendJobSeekerNotification({ providerEmails, candidateName, candidatePhone, candidateEmail, zip, role, licensed, availability, timeline, experience, openToMultiple }) {
  if (!initSendGrid()) throw new Error('SendGrid not configured');
  const from = process.env.SENDGRID_FROM_EMAIL;
  const replyTo = process.env.SENDGRID_REPLY_TO || from;
  const leadMonitorEmail = String(process.env.LEAD_EMAIL_MONITOR || 'contact@besthospice.com').trim();
  const subject = `New Job Seeker Lead — ${toDisplay(role, 'Caregiver')} near ${toDisplay(zip)}`;
  const html = buildJobSeekerEmailHtml({ candidateName, candidatePhone, candidateEmail, zip, role, licensed, availability, timeline, experience, openToMultiple });

  for (const recipient of (providerEmails || [])) {
    const msg = { to: recipient, from, replyTo, subject, html };
    if (leadMonitorEmail && leadMonitorEmail.toLowerCase() !== String(recipient).toLowerCase()) {
      msg.bcc = leadMonitorEmail;
    }
    try {
      await sgMail.send(msg);
    } catch (error) {
      console.error('SendGrid job seeker send failed for', recipient, error?.response?.body || error);
    }
  }
}

async function sendGenericEmail(to, subject, html, { privateNotice = false } = {}) {
  if (!initSendGrid()) throw new Error('SendGrid not configured');
  const msg = {
    to,
    from: process.env.SENDGRID_FROM_EMAIL,
    replyTo: process.env.SENDGRID_REPLY_TO || process.env.SENDGRID_FROM_EMAIL,
    subject,
    html,
    ...(privateNotice ? { trackingSettings: noTracking } : {})
  };
  await sgMail.send(msg);
}

// No request argument. Even the link and subject are identical for every alert.
async function sendUnmatchedRequestAlert() {
  if (!initSendGrid()) throw new Error('SendGrid not configured');
  const url = 'https://www.besthospice.com/admin-main.html?view=unmatched';
  const intro = 'A new care request needs your help finding a provider.';
  const steps = 'Sign in to review Unmatched requests. The newest requests appear first.';
  const privacy = 'Keep personal details in the dashboard. Please do not reply with patient information.';
  const from = process.env.SENDGRID_FROM_EMAIL;
  await sgMail.send({
    to: 'contact@besthospice.com', from, replyTo: process.env.SENDGRID_REPLY_TO || from,
    subject: 'Best Hospice | New unmatched request',
    text: [intro, steps, url, privacy].join('\n\n'),
    html: `<div style="max-width:540px;margin:auto;font:16px/1.55 Arial,sans-serif;color:#173f37">
      <p>Best Hospice and Home Health</p><h2>New unmatched request</h2>
      <p>${intro} ${steps}</p>
      <p><a href="${url}" style="display:inline-block;padding:12px 18px;color:white;background:#20594e;border-radius:10px">Open Unmatched requests</a></p>
      <p style="font-size:14px">${privacy}</p></div>`,
    trackingSettings: noTracking
  });
}

async function sendTestEmail(to) {
  return sendGenericEmail(to, 'Best Hospice and Home Health test email', '<p>This is a test email from Best Hospice and Home Health backend.</p>');
}

module.exports = { sendProviderNotifications, sendLeadStatusNudgeEmail, sendTestEmail, sendGenericEmail, sendJobSeekerNotification, sendDischargeReferralNotifications, sendUnmatchedRequestAlert, emailEnabled };
