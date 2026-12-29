'use strict';
const DAY = 86400000;
// Count Eastern calendar dates, including across midnight and daylight-saving changes.
const eastern = new Intl.DateTimeFormat('en-US', {
  timeZone:'America/New_York', year:'numeric', month:'numeric', day:'numeric'
});
function calendarDay(time) {
  const parts = Object.fromEntries(eastern.formatToParts(time).map(p=>[p.type,p.value]));
  return Date.UTC(+parts.year, +parts.month-1, +parts.day) / DAY;
}
function requestAgeAt(now) {
  const today = calendarDay(now);
  return createdAt => {
    const time = +new Date(createdAt);
    if (createdAt == null || !Number.isFinite(time) || time > now) return {ageDays:null,ageBand:'unknown'};
    const ageDays = today - calendarDay(time);
    return {ageDays,ageBand:ageDays<=3?'immediate':ageDays<=7?'confirm':'historical'};
  };
}
const guidance = {
  immediate:'Review prior contact and confirm the request is still open. Prioritize outreach if help is still needed.',
  confirm:'Check earlier replies. Confirm the family still needs help before contacting providers.',
  historical:'Use this ZIP for provider recruitment only. Do not contact the family based on this old request.',
  unknown:'Check the request date before deciding whether to follow up.'
};
// Deliberately narrow: ZIP alone never identifies a test or an invalid request.
function contactState(email, phone, zip) {
  const e = String(email || '').trim().toLowerCase();
  const p = String(phone || '').replace(/\D/g, '');
  if (String(zip) === '96813' && e === 'me@me.com') return 'known_test';
  return (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) || p.length >= 10) ? 'available' : 'needs_verification';
}
function buildAttentionQueue({ requests = [], leads = [], jobs = [], now = Date.now() }) {
  const items = [];
  const add = (row) => items.push({ ...row, ageDays: Math.max(0, Math.floor((now - new Date(row.createdAt).getTime()) / DAY)) });
  const ageAt = requestAgeAt(now);
  for (const r of requests) {
    const age = ageAt(r.createdAt);
    const state = contactState(r.contactEmail, r.contactPhone, r.zip);
    items.push({ id: 'request:'+r.id, recordId:r.id, kind:'unmatched', zip:r.zip, createdAt:r.createdAt,
      ...age, contactState:state, email:r.contactEmail, phone:r.contactPhone,
      reason:'No provider match was recorded when this request was submitted.',
      next:state==='known_test'?'Test request only. Skip outreach.':guidance[age.ageBand], panel:'Territory' });
  }
  for (const l of leads) {
    if (['admitted', 'bad_lead'].includes(l.adminStatus)) continue;
    const base = { recordId: l.id, zip: l.zip, createdAt: l.createdAt, email: l.clientEmail, phone: l.clientPhone,
      contactState: contactState(l.clientEmail, l.clientPhone, l.zip), panel: 'All Leads' };
    const groups = new Map();
    for (const n of l.notifications || []) {
      if (!groups.has(n.providerId)) groups.set(n.providerId, []);
      groups.get(n.providerId).push(n);
    }
    const failedJobs = jobs.filter(j => j.leadId === l.id && j.status === 'failed');
    const failures = new Set(failedJobs.map(j => j.providerId));
    for (const [id, ns] of groups) {
      // A later accepted attempt resolves an earlier failure for this pair.
      const latest = [...ns].sort((a,b) => new Date(b.createdAt) - new Date(a.createdAt))[0];
      if (latest.status === 'failed') failures.add(id);
      if (latest.status === 'sent' && !failedJobs.some(j => j.providerId === id && new Date(j.updatedAt) > new Date(latest.createdAt))) failures.delete(id);
    }
    for (const id of failures) add({ ...base, id: `notification:${l.id}:${id}`, kind: 'notification', providerId: id,
      provider: groups.get(id)?.[0]?.provider?.name || id,
      reason: 'A notification attempt failed. This is not proof that every notification failed.',
      next: 'Review the provider contact and notification history before deciding whether to resend. Nothing is resent here.' });
    for (const [id, ns] of groups) {
      if (failures.has(id) || !ns.some(n => n.status === 'sent')) continue;
      const o = (l.outcomes || []).find(o => o.providerId === id);
      if (o && ['admitted', 'not_a_fit', 'no_response'].includes(o.status)) continue;
      const since = o?.lastStatusChangedAt || ns.filter(n => n.status === 'sent').sort((a,b) => new Date(a.createdAt)-new Date(b.createdAt))[0].createdAt;
      if (now - new Date(since).getTime() < 7 * DAY) continue;
      add({ ...base, id: `followup:${l.id}:${id}`, kind: 'followup', providerId: id, provider: ns[0].provider?.name || id,
        reason: 'No recorded status change for at least 7 days. The provider may have followed up outside the site.',
        next: 'Check recent correspondence, then prepare a follow-up asking whether contact occurred and the current stage.' });
    }
    if (!groups.size && !jobs.some(j => j.leadId === l.id)) add({ ...base, id: `routing:${l.id}`, kind: 'routing',
      reason: 'No provider notification or queued job is recorded.', next: 'Review the request and routing before contacting a provider.' });
  }
  const priority = { notification: 0, routing: 1, unmatched: 2, followup: 3 };
  return items.sort((a,b) => priority[a.kind]-priority[b.kind] || new Date(b.createdAt)-new Date(a.createdAt));
}
module.exports = { buildAttentionQueue, contactState, requestAgeAt };
