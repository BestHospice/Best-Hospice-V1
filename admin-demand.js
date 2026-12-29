'use strict';

// This report only reads existing records. Contact keys exist in memory for this
// calculation and never appear in the API result, query string or logs.
const { contactState, requestAgeAt } = require('./admin-attention');
const { matchesCareScope, careContactError } = require('./care-contact');
const { isProviderEligibleForConsumerLead, CONSUMER_LEAD_ELIGIBLE_WHERE } = require('./consumer-lead-eligibility');
const DAY = 86400000;
const windows = [30, 90, 180, 365];
const labels = new Map([['hospice care','hospice'],['palliative care','palliative'],['home care','home']]);

function contactKeys(email, phone) {
  const keys = [];
  const e = String(email || '').trim().toLowerCase();
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254 &&
      !/@(?:example\.(?:org|net|com)|[^@]*\.invalid)$/.test(e) && e !== 'me@me.com') keys.push('e'+e);
  const raw = String(phone || '').trim();
  if (!careContactError(raw)) {
    const p = raw.replace(/\D/g,'').replace(/^1(?=\d{10}$)/,'');
    if (!/^(\d)\1+$|^1234567890$|^\d{3}55501\d{2}$/.test(p)) keys.push('p'+p);
  }
  return keys;
}

function classify(timeline) {
  const [prefix, rest] = String(timeline || '').split(/\s*\|\s*/,2);
  const type = rest !== undefined && labels.get(prefix.trim().toLowerCase()) || 'unspecified';
  return { type, urgent:/^urgently\b/i.test((rest ?? prefix).trim()) };
}

// A phone OR email can connect repeats, even if a later submission adds the
// missing field. Merge transitively within one ZIP only. Keep the latest choice.
function groupContacts(records) {
  const owners = new Map();
  const root = n => {
    let x = n;
    while (x.parent) x = x.parent;
    if (n !== x) n.parent = x;
    return x;
  };
  for (const row of records) {
    for (const key of row.keys) {
      const other = owners.get(key);
      if (other) {
        const left = root(row), right = root(other);
        if (left !== right) {
          if (left.at >= right.at) right.parent = left;
          else left.parent = right;
        }
      }
      owners.set(key,row);
    }
  }
  const groups = new Map();
  for (const row of records) {
    const latest = root(row);
    if (!groups.has(latest)) groups.set(latest,new Set());
    for (const key of row.keys) groups.get(latest).add(key);
  }
  return groups;
}

function estimate(zip, providers, lookup) {
  const place = lookup(zip);
  const known = place?.country === 'US' && Number.isFinite(place.latitude) && Number.isFinite(place.longitude);
  if (!known) return {zip, city:'', state:'', counts:null};
  const location = {zip,lat:place.latitude,lon:place.longitude};
  const counts = {hospice:0,home:0,palliative:0,unspecified:0};
  const seen = new Set();
  for (const p of providers) {
    if (!p.email || !isProviderEligibleForConsumerLead(p,location)) continue;
    const key = [p.name,p.lat,p.lon].join('-');
    if (seen.has(key)) continue;
    seen.add(key);
    counts.unspecified++;
    for (const type of labels.values()) if (matchesCareScope(p,type)) counts[type]++;
  }
  return {zip,city:place.city,state:place.state,counts};
}

function buildDemand({requests, leads, providers, days, now, lookup = require('zipcodes').lookup}) {
  const since = now - days*DAY;
  const ageAt = requestAgeAt(now);
  const totals = {submissions:0,tests:0,invalid:0,repeats:0,flagged:0,later:0,review:0,gap:0};
  const byZip = new Map();
  for (const r of requests) {
    const at = +new Date(r.createdAt);
    if (!(at >= since && at <= now)) continue;
    totals.submissions++;
    const zip = String(r.zip || '').trim();
    if (contactState(r.contactEmail,r.contactPhone,zip) === 'known_test') {totals.tests++; continue;}
    const keys = contactKeys(r.contactEmail,r.contactPhone);
    if (!keys.length || !/^\d{5}$/.test(zip) || zip === '00000') {totals.invalid++; continue;}
    if (!byZip.has(zip)) byZip.set(zip,{records:[],sent:new Map(),flagged:new Map()});
    const channel = String(r.firstChannel || '');
    byZip.get(zip).records.push({keys,at,...classify(r.timeline),
      source:/^(google|meta|other)_paid$/.test(channel) ? 'paid' :
        /^(google|bing|other)_organic$/.test(channel) ? 'organic' : 'other'});
  }
  for (const l of leads) {
    const target = byZip.get(l.zip);
    const at = +new Date(l.createdAt);
    if (!target || !(at >= since && at <= now)) continue;
    const bucket = l.adminStatus === 'bad_lead' ? target.flagged :
      l.adminStatus === 'admitted' || l.notifications?.some(n=>n.status==='sent') ? target.sent : null;
    if (!bucket) continue;
    for (const key of contactKeys(l.clientEmail,l.clientPhone)) bucket.set(key,Math.max(at,bucket.get(key)||0));
  }
  const areas = [];
  for (const [zip, data] of byZip) {
    const area = estimate(zip,providers,lookup);
    const groups = groupContacts(data.records);
    totals.repeats += data.records.length - groups.size;
    const segments = new Map();
    for (const [last, keys] of groups) {
      const after = index => Array.from(keys).some(k=>index.get(k)>=last.at);
      if (after(data.flagged)) { totals.flagged++; continue; }
      // A later send to the same contact may relate to different care. Keep it
      // visible separately. Never infer that anyone received care.
      const status = after(data.sent) ? 'later' : area.counts?.[last.type]===0 ? 'gap' : 'review';
      totals[status]++;
      // Classify each distinct contact, never the whole ZIP by its newest request.
      const {ageBand} = ageAt(last.at);
      const id = status+'/'+last.type+'/'+ageBand;
      if (!segments.has(id)) segments.set(id,{status,ageBand,type:last.type,total:0,recent:0,urgent:0,paid:0,organic:0,other:0,latest:0});
      const s = segments.get(id);
      s.total++;
      s[last.source]++;
      s.latest = Math.max(s.latest,last.at);
      if (last.at >= now-30*DAY) s.recent++;
      if (last.urgent && last.at >= now-7*DAY) s.urgent++;
    }
    if (segments.size) areas.push({...area,segments:[...segments.values()]});
  }
  return {asOf:new Date(now).toISOString(),days,totals,areas};
}

async function readDemand(prisma,days,now=Date.now()) {
  const createdAt = {gte:new Date(now-days*DAY),lte:new Date(now)};
  const requests = await prisma.waitlistRequest.findMany({
    where:{createdAt},orderBy:[{createdAt:'asc'},{id:'asc'}],
    select:{zip:true,contactPhone:true,contactEmail:true,timeline:true,createdAt:true,firstChannel:true}
  });
  const zips = [...new Set(requests.map(r=>r.zip))];
  const [leads,providers] = zips.length ? await Promise.all([
    prisma.lead.findMany({
      where:{createdAt,zip:{in:zips},OR:[{adminStatus:{in:['bad_lead','admitted']}},{notifications:{some:{status:'sent'}}}]},
      select:{zip:true,clientEmail:true,clientPhone:true,createdAt:true,adminStatus:true,
        notifications:{where:{status:'sent'},take:1,select:{status:true}}}
    }),
    prisma.provider.findMany({
      where:CONSUMER_LEAD_ELIGIBLE_WHERE,orderBy:{name:'asc'},
      select:{name:true,email:true,internalRole:true,receiveClientLeads:true,lat:true,lon:true,careType:true,serviceRadiusKm:true,serviceZipCodes:true}
    })
  ]) : [[],[]];
  return buildDemand({requests,leads,providers,days,now});
}

function registerDemand(app,prisma,hasAdminAccess) {
  app.get('/api/admin/main/unserved-demand',async (req,res)=>{
    res.set('Cache-Control','private, no-store');
    if (!hasAdminAccess(req,['main'])) return res.status(401).json({error:'Unauthorized'});
    const days = req.query.days ?? '90';
    if (!windows.map(String).includes(days)) return res.status(400).json({error:'Invalid date range'});
    try { res.json(await readDemand(prisma,Number(days))); }
    catch { res.status(500).json({error:'Unable to load demand. Try refreshing.'}); }
  });
}
module.exports = {buildDemand,readDemand,registerDemand};
