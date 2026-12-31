'use strict';
const assert=require('node:assert/strict');
const {ensureQualityWork,opportunities,registerWork,makePreview,nextProgress}=require('../provider-quality-work');
const guides=require('../quality-guides');
const registry=require('../data/cms-hospice-quality-measures.json').measures.filter(m=>m.surfaced);
const source='cms_hospice',ccn='999999',code='H_011_01_OBSERVED';
const period={start:'2024-01-01',end:'2025-12-31'};
const measure={measureCode:code,shortLabel:'Final days',unitLabel:'%',period,comparisonAllowed:true,direction:'higher_better',
  overlapChecks:[{minSharedZips:2,comparableCount:7,median:71}],
  provider:{published:true,suppressed:false,value:60},peers:{comparableCount:12,median:70,lowerThanProvider:3,higherThanProvider:9}};
const q={status:'resolved',facility:{ccn,source,name:'Demo Hospice'},freshness:{qualityRelease:{releaseKey:'2026-11-05'}},measures:[measure]};
const review=overrides=>opportunities({...q,measures:[{...measure,...overrides}]})[0];
for(const def of registry) {
  const p=review({measureCode:def.measureCode});
  assert(p.check&&p.trial&&p.numerator&&p.denominator&&p.definition);
  const choices=guides.options(p.code);
  assert.equal(new Set(choices.map(t=>t.key)).size,3);
  for(const t of choices){
    const chosen=guides.select(p,{taskKey:t.key});
    assert(chosen.source && chosen.question.endsWith('?'));
    assert.equal(chosen.check,chosen.source+' '+chosen.question);
    assert(!/\b(?:ten recent|last ten)\b/i.test(chosen.check));
    const msg=guides.message(chosen,'2027-01-01','Demo');
    assert(msg.text.indexOf(chosen.check)<msg.text.indexOf(chosen.evidence));
    for(const k of ['title','check','trial','numerator','denominator','definition']) assert(t[k]&&msg.text.includes(t[k]));
    assert.equal(chosen.evidence,p.evidence);
    assert(!msg.text.includes('undefined'));
  }
}
assert.equal(review({}).kind,'Investigate');
assert.equal(review({}).check,guides.select(review({}),{}).check);
assert.equal(review({direction:'lower_better'}).kind,'Strength');
assert.equal(review({measureCode:'H_012_09_OBSERVED'}).kind,'Review');
assert.equal(review({overlapChecks:[{minSharedZips:2,comparableCount:6,median:60}]}).kind,'Review');
assert(!review({overlapChecks:[{minSharedZips:2,comparableCount:4,median:33}]}).evidence.includes('33'));
for (const values of [{peers:{comparableCount:4,median:5}},{provider:{published:true,suppressed:true,value:0}},{comparisonAllowed:false},
  {period:null},{measureCode:'invalid'},{direction:'unknown'},{provider:{published:false,suppressed:false,value:5}}]) assert.equal(review(values),undefined);
assert.equal(opportunities({...q,status:'no_verified_identity'}).length,0);
{
  const visits=review({});
  const gaps=review({measureCode:'H_012_02_OBSERVED',shortLabel:'Nursing gaps',direction:'lower_better',
    provider:{published:true,suppressed:false,value:8},peers:{comparableCount:12,median:5,lowerThanProvider:8},
    overlapChecks:[{minSharedZips:2,comparableCount:7,median:6}]});
  const first=(plans,tasks=[])=>guides.forOffice(plans,tasks)[0].recommendation;
  assert.equal(first([visits]).key,'base');
  assert.equal(first([gaps]).key,'base');
  const pair=guides.forOffice([visits,gaps],[]);
  assert.deepEqual(pair.map(p=>p.recommendation.key),['backup','handoff']);
  assert.match(pair[0].recommendation.reason,/60%.*70%.*Nursing gaps.*8%.*5%/);
  assert(!guides.select(pair[0],{taskKey:'preferences'}).reason);
  assert.equal(guides.select(pair[0],{taskKey:'backup'}).reason,pair[0].recommendation.reason);
  for(const other of [{...gaps,ccn:'123456'},{...gaps,period:{...period,end:'2025-10-01'}},{...gaps,hasNarrow:false}])
    assert.equal(first([visits,other]).key,'base');
  for(const item of [review({overlapChecks:[]}),review({direction:'lower_better'}),review({measureCode:'H_012_09_OBSERVED'}),
     review({overlapChecks:[{minSharedZips:2,comparableCount:6,median:60}]}),
     review({provider:{...measure.provider,value:70}})]) assert.equal(first([item]),null);
  const completed={code,status:'completed',snapshot:visits};
  assert.equal(first([{...visits,release:'later'}],[completed]),null);
  assert.equal(first([{...visits,period:{...period,end:'2026-01-31'}}],[completed]).key,'base');
  assert.equal(first([visits],[{code,status:'planned'}]),null);
  assert.equal(first([review({measureCode:'H_012_00_OBSERVED'})]).key,'components');
  assert.equal(guides.forOffice(registry.map(d=>review({measureCode:d.measureCode})),[]).filter(p=>p.recommendation).length,3);
  console.log('PASS tailored priorities, supporting evidence, manual choices and reporting periods');
}
const custom={title:'Review scheduling handoffs',check:'Review the last ten staff handoffs and report the total.',numerator:'Handoffs with a backup',denominator:'handoffs checked'};
const selection=changes=>guides.select(review({}),{taskKey:'custom',custom:{...custom,...changes}});
assert.equal(selection({}).check,custom.check);
for (const changes of [{title:'x'},{check:'Add a note to https://example.org'},{check:'Contact team@example.org'},{check:'Call (555) 010-2000'},{title:'007\nBcc: example'},{numerator:''},{check:'a'.repeat(451)}])assert.throws(()=>selection(changes));
assert.throws(()=>guides.select(review({}),{taskKey:'handoff'}));
assert.throws(()=>guides.select(review({}),{taskKey:'backup',custom}));
const ctx={providerId:'a',provider:{name:'Demo Hospice'},providerUserId:'test'};
const due=new Date(Date.now()+86400000*30).toISOString().slice(0,10);
const request={code,recipient:'employee@example.test',due,location:'a'};
const preview=b=>makePreview(ctx,review({}),{...request,...b},new Date());
for(const recipient of ['a@','a@example.org\nbcc: a@example.org','a@example.org,b@example.org',{},false])assert.throws(()=>preview({recipient}));
assert.throws(()=>preview({due:'2026-02-30'}));
assert.equal(preview({}).id,preview({}).id);
assert.notEqual(preview({}).id,preview({recipient:'b@example.test'}).id);
assert.throws(()=>nextProgress({status:'planned',progress:[]},{before:[2,1],status:'completed',result:'measured'},new Date()));
assert.throws(()=>nextProgress({status:'completed',progress:[]},{before:null,after:null,status:'planned'},new Date()));
console.log('PASS guide coverage, evidence checks, direction, dates, mail validation, aggregate counts');
async function pg(){
  const u=new URL(process.env.TEST_DATABASE_URL);
  assert.equal(u.hostname,'localhost');assert.equal(u.pathname,'/bh_quality_work_test');
  assert.match(u.search,/^\?host=\/private\/tmp\/bhwork\.[a-zA-Z0-9]+$/);
  const db=new (require('@prisma/client').PrismaClient)({datasources:{db:{url:u.href}}});
  const routes={},app={};
  for(const method of ['get','post'])app[method]=(path,auth,handler)=>{assert.equal(auth,guard);routes[path]=handler;};
  const guard=()=>{};
  let sends=0,throwMail=false,lastMessage='';
  const chosen={ccn:'999998',name:'Example',sharedZipCount:4};
  registerWork(app,{db,auth:guard,context:async id=>id?{...ctx,providerId:id}:null,quality:async()=>q,
    competitors:async()=>({status:'resolved',competitors:[chosen]}),mailReady:()=>true,
    send:async(to,subject,html)=>{sends++;lastMessage=html;assert.equal(to,request.recipient);assert(html.includes('60%'));assert(!html.includes('injected'));if(throwMail) throw Error('uncertain');}});
  async function call(path,body={},id='a'){
    const res={code:200,set(){},status(n){this.code=n;return this;},json(data){this.data=data;}};
    await routes['/api/provider/quality-work'+path]({body,providerUserId:id},res);
    return res;
  }
  try{
    assert.equal((await db.$queryRaw`SHOW data_directory`)[0].data_directory,u.searchParams.get('host')+'/data');
    await Promise.all([ensureQualityWork(db),ensureQualityWork(db)]);
    for (const id of ['a','b']) await db.provider.upsert({where:{id},update:{},create:{id,name:'Demo Hospice',email:'staff@example.test',address:'Sample',city:'Phoenix',state:'AZ',zip:'00000',lat:0,lon:0,serviceRadiusKm:1}});
    await db.qualityTask.deleteMany({where:{providerId:{in:['a','b']}}});
    assert.equal((await call('',{},null)).code,401);
    assert.equal((await call('/preview',request,'b')).code,409);
    const p=(await call('/preview',request)).data;
    assert(p.text.includes('30 days'));assert.equal(sends,0);
    const b={...request,previewId:p.id,confirmEmployee:true,text:'injected'};
    assert.equal((await call('/create',{...b,recipient:'changed@example.test'})).code,409);
    assert.equal((await call('/create',{...b,confirmEmployee:false})).code,409);
    const attempts=await Promise.all([call('/create',b),call('/create',b)]);
    assert.equal(attempts.filter(x=>x.data.delivery==='accepted').length,1);
    assert.equal(sends,1);assert.equal((await call('/create',b)).code,409);
    assert.equal((await call('',{},'b')).data.tasks.length,0);
    assert.equal((await call('')).data.plans[0].recommendation,null);
    assert.equal((await call('',{},'b')).data.plans[0].recommendation.key,'base');
    const patch={id:p.id,location:'a',version:0,before:[8,10],after:[9,10],status:'completed',result:'measured'};
    assert.equal((await call('/progress',{...patch,location:'b'},'b')).code,409);
    assert.equal((await call('/progress',patch)).code,200);
    assert.equal((await call('')).data.plans[0].recommendation,null);
    assert.equal((await call('/progress',patch)).code,409);
    assert.equal((await call('/create',b)).code,409);
    const fresh=(await call('/preview',request)).data;
    throwMail=true;
    assert.equal((await call('/create',{...b,previewId:fresh.id})).data.delivery,'unconfirmed');
    assert.equal((await call('/create',{...b,previewId:fresh.id})).code,409);
    assert.equal(sends,2);
    throwMail=false;
    assert.equal((await call('/preview',{...request,taskKey:'handoff'})).code,400);
    const backup={...request,taskKey:'backup'};
    const backupId=(await call('/preview',backup)).data.id;
    const approved={...backup,previewId:backupId,confirmEmployee:true};
    assert.equal((await call('/create',{...approved,taskKey:'preferences'})).code,409);
    assert.equal((await call('/create',approved)).data.delivery,'accepted');
    assert(lastMessage.includes('Verify backup coverage'));
    const write={...request,taskKey:'custom',custom};
    const check=(await call('/preview',write)).data;
    assert(check.text.includes(custom.title)&&check.text.includes(custom.check));
    const ready={...write,confirmEmployee:true,previewId:check.id};
    assert.equal((await call('/create',ready)).code,409);
    ready.confirmNoPatientData=true;
    assert.equal((await call('/create',{...ready,custom:{...custom,check:'Changed after preview.'}})).code,409);
    assert.equal((await call('/create',ready)).data.delivery,'accepted');
    assert(lastMessage.includes(custom.title)&&lastMessage.includes(custom.numerator));
    assert.equal((await call('/preview',{...write,custom:{...custom,title:custom.title.toUpperCase()}})).code,409);
    assert.equal(sends,4);
    await ensureQualityWork(db);
    const active=(await call('')).data.tasks.filter(t=>t.status!=='completed');
    assert.equal(active.length,3);
    assert.equal(active.find(t=>t.snapshot.taskKey==='custom').snapshot.check,custom.check);
    assert.equal((await call('',{},'b')).data.tasks.length,0);
    console.log('PASS concurrent tasks per measure, custom preview integrity, duplicate prevention and startup');

    assert.equal((await call('/watch',{location:'a',ccns:['invalid']})).code,400);
    assert.equal((await call('/watch',{location:'a',ccns:[chosen.ccn]})).code,200);
    const releases=['2026-02-05','2026-05-05','2026-08-05','2026-11-05'];
    for (const releaseKey of releases) await db.cmsRelease.upsert({where:{id:releaseKey},update:{},create:{
      id:releaseKey,source,releaseKey,capturedAt:new Date(releaseKey),datasetCount:1}});
    await db.cmsMeasureDefinition.upsert({where:{id:'demo'},update:{},create:{id:'demo',source,measureCode:code,
      cmsMeasureName:'Example',shortLabel:'Example',dimension:'visits',family:'hci',valueKind:'percent',direction:'higher_better',
      decimals:1,unitLabel:'%',surfaced:true}});
    for (const facilityId of [ccn,chosen.ccn]) {
      await db.cmsFacility.upsert({where:{id:facilityId},update:{},create:{id:facilityId,source,ccn:facilityId,name:'Fixture',
        address:'Example',city:'Test',state:'AZ',zip:'00000',firstSeenReleaseId:releases[0],lastSeenReleaseId:releases[3]}});
      for (const [i,releaseId] of releases.entries()){
        const id=facilityId+releaseId;
        await db.cmsFacilityMeasure.upsert({where:{id},update:{},create:{id,source,facilityId,releaseId,measureCode:code,
          periodStart:new Date(i===3?'2024-01-01':'2023-01-01'),periodEnd:new Date(i===3?'2025-12-31':'2024-12-31'),
          suppressed:facilityId===chosen.ccn && i===3,valueNumeric:[61,61,62,60][i],valueRaw:'fixture',footnoteCodes:[]}});
      }
    }
    const observed=(await call('/history')).data;
    assert.equal(observed.selected.length,1);
    assert.deepEqual(observed.series[0].series[0].map(x=>x.change),['newer','revised','repeated','unavailable']);
    assert.equal(observed.series[0].series[1].length,3);
    assert.equal((await call('/history',{},'b')).data.selected.length,0);
    const originalSends=sends;
    throwMail=false;
    ctx.provider.internalRole='cms_reference';
    ctx.provider.state='AZ';
    const hi={...request,location:'b'};
    assert.equal((await call('',{},'b')).data.canSend,false);
    assert.equal((await call('/preview',{...hi,recipient:'unlinked@example.test'},'b')).code,400);
    ctx.provider.state='HI';
    const office=(await call('',{},'b')).data;
    assert(office.testOffice&&office.canSend);
    assert.equal((await call('/preview',{...hi,recipient:''},'b')).code,200);
    assert.equal((await call('/preview',{...hi,recipient:'unlinked@example.test'},'b')).code,400);
    const user=await db.providerUser.upsert({where:{email:hi.recipient},update:{emailVerifiedAt:null},
      create:{email:hi.recipient,passwordHash:'fixture'}});
    await db.providerUserProvider.deleteMany({where:{providerUserId:user.id}});
    const link=async providerId=>db.providerUserProvider.create({data:{providerId,providerUserId:user.id}});
    await link('b');
    assert.equal((await call('/preview',hi,'b')).code,400);
    await db.providerUser.update({where:{id:user.id},data:{emailVerifiedAt:new Date()}});
    const testPreview=(await call('/preview',hi,'b')).data;
    assert(testPreview.subject.startsWith('[TEST]')&&testPreview.text.includes('Hawaii dashboard test only'));
    const testSend={...hi,previewId:testPreview.id,confirmEmployee:true};
    await db.providerUserProvider.deleteMany({where:{providerUserId:user.id}});
    await link('a');
    assert.equal((await call('/create',testSend,'b')).code,400);
    assert.equal(sends,originalSends);
    await link('b');
    assert.equal((await call('/create',testSend,'b')).data.delivery,'accepted');
    assert.equal((await call('/create',testSend,'b')).code,409);
    assert.equal(sends,originalSends+1);
    assert(lastMessage.includes('Hawaii dashboard test only'));
    assert.equal((await call('',{},'b')).data.tasks.length,1);
    console.log('PASS Hawaii test assignment, verified login, location isolation, removed access, mail labeling and duplicate protection');
    console.log('PASS migrated PostgreSQL, simultaneous create, mail stub, uncertain delivery, stale previews, scope isolation, progress and watchlist');
  }finally{await db.$disconnect();}
}
if(process.env.TEST_DATABASE_URL)pg().catch(e=>{console.error(e);process.exitCode=1;});
