'use strict';
const { createHash } = require('node:crypto');
const guides = require('./quality-guides');
const { QUALITY_SOURCE, MIN_COMPARABLE_PEERS } = require('./cms-hospice-quality');
const { movement } = require('./provider-executive-report');
const day = d => d.toISOString().slice(0,10);
const error = (message, status = 400) => { throw Object.assign(new Error(message), { publicStatus:status }); };
const escape = s => s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const display = (v, unit) => String(v) + (unit === '%' ? '%' : ' ' + unit);
const validGroup = c => c?.comparableCount >= MIN_COMPARABLE_PEERS && Number.isFinite(c.median);
const isTestOffice = ctx => ctx.provider.internalRole === 'cms_reference' && ctx.provider.state === 'HI';

function opportunities(q) {
  if (q?.status !== 'resolved' || q.facility?.source !== QUALITY_SOURCE || !q.facility.ccn || !q.facility.name ||
      !q.freshness?.qualityRelease?.releaseKey) return [];
  const out = [];
  for (const m of q.measures) {
    const guide = guides[m.measureCode];
    if (!Array.isArray(guide) || !m.provider?.published || m.provider.suppressed !== false ||
        !Number.isFinite(m.provider.value) || !m.comparisonAllowed || !validGroup(m.peers) ||
        !m.period?.start || !m.period.end || m.period.start > m.period.end ||
        !['higher_better','lower_better'].includes(m.direction)) continue;
    const [why,owner,check,trial,numerator,denominator,definition] = guide;
    const { value } = m.provider;
    const { median, comparableCount:count } = m.peers;
    const groups = (m.overlapChecks || []).filter(validGroup);
    const narrow = groups.filter(c => c.minSharedZips > 1);
    const shift = narrow.some(c => Math.sign(value-c.median) !== Math.sign(value-median));
    const lower = m.direction === 'lower_better';
    const descriptive = m.measureCode === 'H_012_09_OBSERVED';
    const kind = descriptive || shift || value === median ? 'Review' : (lower ? value < median : value > median) ? 'Strength' : 'Investigate';
    const note = descriptive ? 'A weekend share is descriptive. Check whether agreed callback times were met, regardless of the share.'
      : shift ? 'The comparison changes direction or reaches a tie in a narrower group. Check local evidence first.'
      : !narrow.length ? 'Only the broad comparison has enough peers. Treat this as a question for review.'
      : kind === 'Strength' ? 'Look for a practice worth preserving. Only change a process if the review identifies a problem.'
      : 'Check the current process before deciding whether to change it.';
    const unit = m.unitLabel;
    const evidence = display(value,unit) + ' compared with a median of ' + display(median,unit) +
      ' for ' + count + ' other hospices sharing at least one service ZIP. ' +
      narrow.map(c => c.minSharedZips + '+ shared ZIPs, median ' + display(c.median,unit) + ' (' + c.comparableCount + ' peers). ').join('') +
      'CMS period ' + m.period.start + ' to ' + m.period.end + '. Archive ' + q.freshness.qualityRelease.releaseKey + '.';
    out.push({code:m.measureCode,label:m.shortLabel,facility:q.facility.name,ccn:q.facility.ccn,release:q.freshness.qualityRelease.releaseKey,
      period:m.period,value,unit,median,count,kind,note,evidence,why,owner,check,trial,numerator,denominator,definition,
      hasNarrow:narrow.length>0,shared:!!q.facility.metricScope,
      peerShare:((kind === 'Strength') !== lower ? m.peers.lowerThanProvider : m.peers.higherThanProvider) / count || 0});
  }
  const order = {Investigate:0,Review:1,Strength:2};
  return out.sort((a,b)=>order[a.kind]-order[b.kind] || b.peerShare-a.peerShare || a.code.localeCompare(b.code));
}

function makePreview(ctx, plan, body, now, previous) {
  const due = body.due;
  if (typeof due !== 'string' || !/^\d{4}-\d\d-\d\d$/.test(due) || !Number.isFinite(Date.parse(due)) ||
      day(new Date(due)) !== due || due < day(new Date(+now-12*3600000)) || due > day(new Date(+now + 366*86400000)))
    error('Choose a valid due date within the next year.');
  if (typeof body.recipient !== 'string') error('Enter one work address or leave it blank.');
  const recipient = body.recipient.trim().toLowerCase();
  if (recipient && (recipient.length > 254 || recipient.includes('..') ||
      !/^[a-z0-9][a-z0-9._+'-]{0,63}@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,63}$/.test(recipient)))
    error('Enter one valid employee work email.');
  const test = isTestOffice(ctx);
  const office = [ctx.provider.name,ctx.provider.city,ctx.provider.state].filter(Boolean).join(' · ');
  let {subject,text} = guides.message(plan, due, test ? 'the Hawaii test office' : office || plan.facility);
  if (test) {
    subject = '[TEST] ' + subject;
    text = 'Hawaii dashboard test only. No patient care action is requested. Use fictional examples only.\n\n' + text;
  }
  const id = createHash('sha256').update(JSON.stringify([ctx.providerId,previous,plan,recipient,subject,text])).digest('hex');
  return { id,recipient,subject,text,due };
}

const statuses = ['planned','in_progress','completed'];
function nextProgress(task, body, now) {
  if (task.status === 'completed' || !statuses.includes(body.status) || statuses.indexOf(body.status)<statuses.indexOf(task.status))
    error('Choose a valid next step.');
  const pair = input => {
    if (input === null) return null;
    if (!Array.isArray(input) || input.length !== 2 || !input.every(Number.isSafeInteger) ||
        input[0]<0 || input[0]>input[1] || input[1]<1 || input[1]>1000000)
      error('Use whole counts. The first count cannot exceed the total and the total must be positive.');
    return input;
  };
  const before = pair(body.before), after = pair(body.after);
  if (after && !before) error('Enter baseline counts first.');
  const result = body.status === 'completed' ? body.result : null;
  if (body.status === 'completed' && !['measured','no_change','inconclusive'].includes(result)) error('Choose a review outcome.');
  if (result === 'measured' && !after) error('Include both sets of counts for a measured test.');
  return [...task.progress,{at:now.toISOString(),status:body.status,before,after,result}];
}

async function history(db,q,peers) {
  const codes = q.measures.filter(m=>Array.isArray(guides[m.measureCode])).map(m=>m.measureCode);
  const ccns = [q.facility.ccn,...peers.map(p=>p.ccn)];
  const rows = await db.$queryRaw`
    WITH releases AS (
      SELECT r.id, r."releaseKey" FROM "CmsRelease" r
      WHERE r.source = ${QUALITY_SOURCE} AND r."releaseKey" <= ${q.freshness.qualityRelease.releaseKey}
        AND EXISTS (SELECT 1 FROM "CmsFacilityMeasure" m WHERE m."releaseId"=r.id AND m.source=r.source)
      ORDER BY r."releaseKey" DESC LIMIT 6
    )
    SELECT r."releaseKey", f.ccn, m."measureCode", m."periodStart", m."periodEnd", m."valueNumeric"
    FROM releases r JOIN "CmsFacilityMeasure" m ON r.id=m."releaseId"
    JOIN "CmsFacility" f ON f.id=m."facilityId" AND f.source=m.source
    WHERE m.source=${QUALITY_SOURCE} AND f.ccn=ANY(${ccns}::text[]) AND m."measureCode"=ANY(${codes}::text[])
      AND NOT m.suppressed AND m."valueNumeric" IS NOT NULL AND m."periodStart" IS NOT NULL AND m."periodEnd" IS NOT NULL
    ORDER BY r."releaseKey" DESC`;
  return q.measures.filter(m=>codes.includes(m.measureCode)).map(m=>{
    const series = ccns.map(ccn=>{
      const values = rows.filter(r=>r.ccn===ccn && r.measureCode===m.measureCode);
      return values.map((r,i)=>{
        const period = {start:day(r.periodStart),end:day(r.periodEnd)};
        const change = movement({period,provider:{value:r.valueNumeric}},values[i+1]);
        return {archive:r.releaseKey,period,value:r.valueNumeric,change:change.kind};
      });
    });
    return {label:m.shortLabel,unit:m.unitLabel,code:m.measureCode,series};
  });
}

// Apply the checked-in migrations under one lock. Skip the obsolete per-measure
// index on startup because a measure can now have several open tasks.
async function ensureQualityWork(db) {
  const ddl = ['20261231020000_quality_work','20261231030000_quality_task_choices'].flatMap(migration=>{
    const file = require('node:path').join(__dirname,'prisma/migrations',migration,'migration.sql');
    return require('node:fs').readFileSync(file,'utf8').split(';').map(sql=>sql.trim())
      .filter(sql=>sql && !sql.startsWith('CREATE UNIQUE INDEX IF NOT EXISTS "QualityTask_active"'));
  });
  await db.$transaction(async tx=>{
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(69351207)`;
    for(const statement of ddl) await tx.$executeRawUnsafe(statement);
  });
}

function registerWork(app,{db,auth,context,quality,competitors,mailReady,send}) {
  function route(method,path,handler) {
    app[method]('/api/provider/quality-work'+path,auth,async(req,res)=>{
      res.set('Cache-Control','private, no-store');
      try {
        if (!quality) error('Quality reports are disabled.',404);
        const ctx=await context(req.providerUserId);
        if (!ctx) error('Sign in again.',401);
        if (method !== 'get' && req.body?.location !== ctx.providerId)
          error('Your selected office changed. Reload before continuing.',409);
        const result=await handler(ctx,req.body || {});
        res.json(result);
      } catch(e) {
        if (e.publicStatus) return res.status(e.publicStatus).json({error:e.message});
        if (['P2002','P2034'].includes(e.code)) return res.status(409).json({error:'This item changed. Reload to check its status.'});
        res.status(503).json({error:'Unable to verify the result. Refresh and check the tracker before taking further action.'});
      }
    });
  }
  const canSend=ctx=>(ctx.provider.internalRole == null || isTestOffice(ctx)) && mailReady();
  async function checkRecipient(client,ctx,email) {
    if (!email || !isTestOffice(ctx)) return;
    const linked=await client.providerUser.findFirst({
      where:{email,emailVerifiedAt:{not:null},links:{some:{providerId:ctx.providerId}}},
      select:{id:true}
    });
    if (!linked) error('Use a verified login email for the Hawaii test office, or leave the address blank.');
  }
  const tasksFor=providerId=>db.qualityTask.findMany({where:{providerId},orderBy:{createdAt:'desc'},
    select:{id:true,code:true,due:true,recipient:true,delivery:true,status:true,snapshot:true,progress:true,version:true,createdAt:true}});
  async function workspace(ctx){
    const [q,tasks]=await Promise.all([quality(db,ctx.providerId),tasksFor(ctx.providerId)]);
    return {q,tasks,plans:guides.forOffice(opportunities(q),tasks)};
  }
  route('get','',async ctx=>{
    const {q,tasks,plans}=await workspace(ctx);
    return {location:ctx.providerId,name:ctx.provider.name,city:ctx.provider.city,state:ctx.provider.state,
      plans,tasks,canSend:canSend(ctx),testOffice:isTestOffice(ctx),canWatch:!!competitors,scope:q.facility?.metricScope?.notice,
      release:q.freshness?.qualityRelease?.releaseKey,ccn:q.facility?.ccn};
  });
  async function prepare(ctx,b) {
    const {plans}=await workspace(ctx);
    const measure=plans.find(p=>p.code===b.code);
    if (!measure) error('This comparison is unavailable. Refresh to see current measures.',409);
    let plan;
    try { plan=guides.select(measure,b); }
    catch(e) { error(e.message); }
    // The title identifies a custom task within its measure. Editing the due
    // date, recipient or instructions must not create a second open copy.
    const taskKey=plan.taskKey==='custom'
      ? 'custom-'+createHash('sha256').update(plan.title.normalize('NFKC').toLowerCase()).digest('hex')
      : plan.taskKey;
    const last=await db.qualityTask.findFirst({where:{providerId:ctx.providerId,code:plan.code,taskKey},orderBy:{createdAt:'desc'}});
    if (last?.delivery==='unconfirmed' && b.recipient) error('Previous delivery unconfirmed. Check with your colleague and create a tracker-only task.',409);
    if (last && last.status!=='completed') error('This task is already open. Check the tracker or choose another task.',409);
    const preview=makePreview(ctx,plan,b,new Date(),last?.id);
    if (preview.recipient && !canSend(ctx)) error('Email is unavailable. Save a task without an address instead.');
    return {preview,plan,taskKey};
  }
  route('post','/preview',async(ctx,b)=>{
    const {preview}=await prepare(ctx,b);
    await checkRecipient(db,ctx,preview.recipient);
    return preview;
  });
  route('post','/create',async(ctx,b)=>{
    const {preview,plan,taskKey}=await prepare(ctx,b);
    const {id,recipient,due,subject,text}=preview;
    if (plan.taskKey==='custom' && b.confirmNoPatientData!==true) error('Confirm the task contains no patient information.',409);
    if (b.previewId!==id || (recipient && b.confirmEmployee!==true)) error('Review the current task and confirm the recipient.',409);
    const providerId=ctx.providerId;
    // Reserve the intent before sending. A timeout or a crash leaves a visible,
    // non-retryable task. A unique index also prevents competing open reviews.
    await db.$transaction(async tx=>{
      if (recipient) {
        await checkRecipient(tx,ctx,recipient);
        const count=await tx.qualityTask.count({where:{providerId,recipient:{not:null},createdAt:{gte:new Date(Date.now()-86400000)}}});
        if (count>=10) error('Office email limit reached for this 24-hour period.',429);
      }
      await tx.qualityTask.create({data:{id,providerId,createdBy:ctx.providerUserId,code:plan.code,taskKey,snapshot:plan,
        due,recipient:recipient||null,delivery:recipient?'unconfirmed':'not_requested',progress:[]}});
    },{isolationLevel:'Serializable'});
    let delivery=recipient?'unconfirmed':'not_requested';
    if (recipient) {
      try {
        await send(recipient,subject,'<div style="font:16px/1.6 sans-serif;color:#163f39;max-width:620px">'+
          escape(text).split('\n\n').map(p=>'<p>'+p.replaceAll('\n','<br>')+'</p>').join('')+'</div>');
        delivery='accepted';
      } catch(e) {
        if (Number.isInteger(e.code) && e.code>=400 && e.code<500) delivery='rejected';
      }
      await db.qualityTask.updateMany({where:{id,providerId},data:{delivery}});
    }
    return {id,delivery};
  });
  route('post','/progress',async(ctx,b)=>{
    if (typeof b.id!=='string' || !Number.isInteger(b.version)) error('Invalid task.');
    const where={id:b.id,providerId:ctx.providerId,version:b.version};
    const task=await db.qualityTask.findFirst({where});
    if (!task) error('Task changed or unavailable. Refresh to see the latest review.',409);
    const progress=nextProgress(task,b,new Date());
    const saved=await db.qualityTask.updateMany({where,data:{progress,status:b.status,version:{increment:1}}});
    if (!saved.count) error('Someone updated this task first. Please refresh.',409);
    return {saved:true};
  });
  async function market(ctx) {
    if (!competitors) return [];
    const result=await competitors(db,ctx.providerId);
    return result.status==='resolved' ? result.competitors.map(({ccn,name,sharedZipCount})=>({ccn,name,sharedZipCount})) : [];
  }
  route('get','/history',async ctx=>{
    const [q,choices,watch]=await Promise.all([quality(db,ctx.providerId),market(ctx),
      db.qualityWatch.findMany({where:{providerId:ctx.providerId}})]);
    if (q.status!=='resolved' || q.facility?.source!==QUALITY_SOURCE || !q.freshness?.qualityRelease) return {series:[]};
    const selected=choices.filter(c=>watch.some(w=>w.ccn===c.ccn));
    return {location:ctx.providerId,choices,selected,archive:q.freshness.qualityRelease.releaseKey,
      series:await history(db,q,selected)};
  });
  route('post','/watch',async(ctx,b)=>{
    if (!competitors || !Array.isArray(b.ccns) || b.ccns.length>5 || new Set(b.ccns).size!==b.ccns.length)
      error('Choose up to five different comparison hospices.');
    const choices=await market(ctx);
    if (!b.ccns.every(ccn=>choices.some(c=>c.ccn===ccn))) error('Only current overlapping hospices can be saved.');
    const providerId=ctx.providerId;
    await db.$transaction(async tx=>{
      await tx.qualityWatch.deleteMany({where:{providerId}});
      if (b.ccns.length) await tx.qualityWatch.createMany({data:b.ccns.map(ccn=>({providerId,ccn}))});
    },{isolationLevel:'Serializable'});
    return {saved:true};
  });
}
module.exports={ensureQualityWork,registerWork,opportunities,makePreview,nextProgress,history};
