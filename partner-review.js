'use strict';
const { buildExecutiveReport } = require('./provider-executive-report');
const { opportunities } = require('./provider-quality-work');
const guides = require('./quality-guides');
const { QUALITY_SOURCE } = require('./cms-hospice-quality');
const iso = d => d.toISOString().slice(0,10);

// The preview is an allowlist, never a hidden full report in the browser.
function summarize(cms, plans) {
  if (cms.status !== 'ok') return [];
  return plans.flatMap(p => {
    const m = cms.measures.find(x => x.code === p.code);
    if (!m?.peer) return [];
    const kind = m.contextOnly || !p.hasNarrow ? 'Review' : p.kind;
    const {code,label,value,median,count,period,unit,why,note} = p;
    const row = {code,label,value,median,count,period,unit,why,note,kind,
      rank:m.peer.rank, ties:m.peer.ties, lower:m.lower, change:m.change};
    if (p.recommendation && kind === 'Investigate') {
      const selected = guides.select(p,{taskKey:p.recommendation.key});
      const {title,owner,check,trial,numerator,denominator,definition,taskKey} = selected;
      row.action = {title,owner,check,trial,numerator,denominator,definition,taskKey};
    } else row.hold = p.hold;
    return [row];
  });
}

function meeting(rows) {
  const gaps = rows.filter(m => m.kind === 'Investigate');
  const strengths = rows.filter(m => m.kind === 'Strength');
  const lead = gaps.find(m=>m.action) || gaps[0];
  // A contrast must use precisely the same reporting window. No causal inference.
  const paired = lead ? strengths.filter(m => m.period.start === lead.period.start &&
      m.period.end === lead.period.end && m.unit === lead.unit) : [];
  const contrast = paired.find(m => m.code==='RECOMMEND_TBV') || paired[0];
  return {strengths:strengths.slice(0,3), gaps:gaps.slice(0,3), lead, contrast};
}

function taskSummary(tasks,now) {
  return tasks.map(t => {
    const s=t.snapshot || {};
    const progress=t.progress?.at(-1);
    const custom=s.taskKey==='custom';
    return {code:t.code,title:custom?'Custom review':s.title||s.label||'Team review',
      owner:custom?'Office team':s.owner, assigned:!!t.recipient,
      status:t.status,due:t.due,late:t.status!=='completed' && t.due<iso(now),
      before:progress?.before,after:progress?.after,result:progress?.result,
      metric:!custom && s.numerator && s.denominator ? s.numerator+' / '+s.denominator : null};
  }).sort((a,b)=>Number(a.status==='completed')-Number(b.status==='completed')||a.due.localeCompare(b.due));
}

async function comparisons(db,ctx,cms,rows,market) {
  if (!market || !rows.length) return [];
  const q=await market(db,ctx.providerId);
  if(q.status!=='resolved'||q.facility?.ccn!==cms.ccn||q.facility.source!==QUALITY_SOURCE) return [];
  const overlap=q.competitors.filter(p=>p.ccn!==cms.ccn && p.sharedZipCount>0);
  if (!overlap.length) return [];
  const scores=await db.$queryRaw`
    SELECT f.ccn, m."measureCode", m."valueNumeric", m."periodStart", m."periodEnd"
    FROM "CmsFacilityMeasure" m JOIN "CmsRelease" r ON r.id=m."releaseId" AND r.source=m.source
    JOIN "CmsFacility" f ON f.id=m."facilityId" AND f.source=m.source
    WHERE m.source=${QUALITY_SOURCE} AND r."releaseKey"=${cms.release}
      AND f.ccn=ANY(${overlap.map(p=>p.ccn)}::text[]) AND m."measureCode"=ANY(${rows.map(m=>m.code)}::text[])
      AND NOT m.suppressed AND m."valueNumeric" IS NOT NULL
      AND m."periodStart" IS NOT NULL AND m."periodEnd" IS NOT NULL`;
  const byCode=new Map(rows.map(m=>[m.code,m]));
  const values=new Map();
  for(const r of scores){
    const m=byCode.get(r.measureCode);
    if(!m || !Number.isFinite(r.valueNumeric) || iso(r.periodStart)!==m.period.start || iso(r.periodEnd)!==m.period.end) continue;
    if(!values.has(r.ccn)) values.set(r.ccn,{});
    values.get(r.ccn)[m.code]=r.valueNumeric;
  }
  return overlap.filter(p=>values.has(p.ccn)).map(({ccn,name,sharedZipCount}) =>
    ({ccn,name,sharedZipCount,scores:values.get(ccn)}));
}

async function review(db,ctx,{quality,market,funnel,month,now=new Date(),access}) {
  if (month !== undefined && !require('./provider-executive-report').reportWindow(now,month)) return null;
  const q=quality && await quality(db,ctx.providerId);
  const report=await buildExecutiveReport(db,ctx.provider,{now,month,funnel,quality:q?async()=>q:null});
  if (!report) return null;
  const {cms,location,address,activity,priorMonth,months}=report;
  const tasks=access.full && !ctx.access.limited ? await db.qualityTask.findMany({
    where:{providerId:ctx.providerId},orderBy:{due:'asc'},
    select:{code:true,snapshot:true,status:true,progress:true,due:true,recipient:true}
  }):[];
  const plans=guides.forOffice(opportunities(q),tasks);
  const rows=summarize(cms,plans);
  const summary=meeting(rows);
  const base={location,address,month:report.month,months,priorMonth,activity,access,
    status:cms.status,ccn:cms.ccn,facility:cms.facility,release:cms.release,scope:q?.facility?.metricScope?.notice,
    generated:iso(now),gapCount:rows.filter(r=>r.kind==='Investigate').length,
    strengthCount:rows.filter(r=>r.kind==='Strength').length};
  if(!access.full){
    const first=summary.lead || summary.strengths[0];
    if(first){
      const {label,value,unit,median,count,period,kind,lower}=first;
      base.preview={label,value,unit,median,count,period,kind,lower};
    }
    return base;
  }
  if(ctx.access.limited) for (const r of rows) {delete r.action; delete r.hold;}
  const peers=await comparisons(db,ctx,cms,rows,market);
  return {...base, rows, peers, tasks:taskSummary(tasks,now),
    lead:summary.lead?.code,contrast:summary.contrast?.code,
    priorities:summary.gaps.map(m=>m.code),strengths:summary.strengths.map(m=>m.code)};
}
// Match the executive report's existing per-office analytics permissions.
function registerReview(app,{db,auth,context,quality,market,funnel}) {
  app.get('/api/provider/business-review/highlight',auth,async(req,res)=>{
    res.set('Cache-Control','private, no-store');
    try{
      const id=req.get('X-Provider-Location');
      if(!id) return res.sendStatus(400);
      const ctx=await context(req.providerUserId,'analytics',id);
      if(!ctx || id!==ctx.providerId) return res.sendStatus(403);
      if(!quality) return res.json({});
      const findings=require('./provider-quality-work').opportunities(await quality(db,id))
        .filter(p=>p.hasNarrow && ['Investigate','Strength'].includes(p.kind));
      if(!findings.length) return res.json({});
      const {label,value,unit,median,count,period,kind}=findings[0];
      res.json({id,label,value,unit,median,count,period,kind,full:true});
    }catch{res.sendStatus(503);}
  });
  app.get('/api/provider/business-review',auth,async(req,res)=>{
    res.set('Cache-Control','private, no-store');
    try{
      const ctx=await context(req.providerUserId,'analytics',req.get('X-Provider-Location'));
      if(!ctx) return res.status(401).json({error:'Sign in again.'});
      const rights={full:true,limited:ctx.access.limited};
      const data=await review(db,ctx,{quality,market,funnel,access:rights,month:req.query.month});
      if(!data) return res.status(400).json({error:'Choose a completed month.'});
      res.json(data);
    }catch{ if(!res.headersSent) res.status(503).json({error:'Review unavailable.'}); }
  });
}
module.exports={review,meeting,comparisons,taskSummary,summarize,registerReview};
