'use strict';
const assert = require('node:assert/strict');
const { buildPortfolio } = require('../provider-portfolio');
const now = new Date('2026-12-15T12:00Z');
const offices = ['a','b','c','d'].map(id => ({ id, name:'Location ' + id, city:'Phoenix',state:'AZ',address:'Office ' + id }));
const resolve = async (db,id) => id==='d' ? {status:'no_verified_identity'} :
  {status:'resolved',facility:{source:'cms_hospice',ccn:id==='c'?'000002':'000001'}};
let calls=0;
async function quality(db,id,{excludeCcns}) {
  calls++;
  assert.deepEqual([...excludeCcns],['000001','000002']);
  const measure = {measureCode:'H_011_01_OBSERVED',provider:{published:true,value:56},comparisonAllowed:true,
    period:{start:'2024-01-01',end:'2025-12-31'},direction:'higher_better',
    peers:{comparableCount:id==='a'?36:3,median:61},overlapChecks:[{minSharedZips:5,comparableCount:10,median:60}]};
  return {...await resolve(db,id),freshness:{qualityRelease:{releaseKey:'2026-11-05'}},
    measures:[measure,{...measure,measureCode:'RECOMMEND_TBV',provider:{published:true,suppressed:true,value:83}}]};
}
async function run() {
  const db={providerUserProvider:{findMany:async ({where,select})=>{
    assert.deepEqual(Object.keys(select.provider.select).sort(),['address','city','id','name','state']);
    return where.providerUserId==='mine' ? offices.map(p=>({provider:{...p}})) : [];
  }}};
  const options={quality,resolve,now,funnel:false};
  assert.equal(await buildPortfolio(db,'other',options),null);
  const p=await buildPortfolio(db,'mine',options);
  assert.equal(p.activity,null);
  assert.equal(p.locations[3].ccn,null);
  assert.equal(calls,2);
  assert.equal(p.groups.length,2);
  assert.deepEqual(p.groups[0].ids,['a','b']);
  assert.equal(p.groups[0].shared,true);
  assert.equal(p.groups[0].visits.stable,true);
  assert.equal(p.groups[0].recommend,null);
  assert.equal(p.groups[1].visits.median,undefined);
  assert.equal((await buildPortfolio(db,'mine',{now,quality:null})).groups.length,0);
  console.log('PASS linked scope, shared and unresolved CCNs, hidden data, peer exclusions, disabled gates');
}
async function pg() {
  const u=new URL(process.env.TEST_DATABASE_URL);
  assert.equal(u.hostname,'localhost');
  assert.equal(u.port,'55491');
  assert.equal(u.pathname,'/postgres');
  assert.match(u.search,/^\?host=\/private\/tmp\/bh-portal\.[a-zA-Z0-9]+$/);
  const db=new (require('@prisma/client').PrismaClient)({datasources:{db:{url:u.href}}});
  const rollback=new Error('rollback');
  try {
    await db.$transaction(async tx=>{
      assert.equal((await tx.$queryRaw`SHOW data_directory`)[0].data_directory,u.searchParams.get('host')+'/db');
      assert.equal(await tx.provider.count(),0);
      for(const p of offices) await tx.provider.create({data:{...p,email:'test@example.test',zip:'00000',lat:0,lon:0,serviceRadiusKm:1}});
      await tx.providerUser.create({data:{id:'test',email:'test@example.test',passwordHash:'',activeProviderId:'b',
        links:{create:['a','b'].map(providerId=>({providerId}))}}});
      for(const [id,day] of [['dup','2026-11-01'],['single','2026-11-30'],['old','2026-10-31'],['new','2026-12-01'],['other','2026-11-17']]){
        await tx.lead.create({data:{id,zip:'00000',submittedBy:'test',createdAt:new Date(day)}});
      }
      for(const [providerId,leadId,status='sent'] of [['a','dup'],['a','dup'],['b','dup'],['a','single'],['a','old'],['a','new'],['b','other','failed'],['c','other']]){
        await tx.leadNotification.create({data:{providerId,leadId,status}});
      }
      await tx.leadOutcome.create({data:{providerId:'a',leadId:'dup',status:'admitted'}});
      const p=await buildPortfolio(tx,'test',{now,quality:null,funnel:true});
      assert.equal(p.month,'2026-11');
      assert.deepEqual(p.activity,{sent:2,contacted:0,admitted:1,pending:1});
      assert.equal(p.locations.length,2);
      assert.equal(p.locations[1].activity.pending,1);
      assert.equal(p.locations[0].activity.sent,2);
      assert.equal((await tx.providerUser.findUnique({where:{id:'test'}})).activeProviderId,'b');
      assert(!JSON.stringify(p).includes('example.test'));
      throw rollback;
    });
  } catch(e) { if (e!==rollback) throw e; }
  finally { await db.$disconnect(); }
  console.log('PASS isolated PostgreSQL overlap, retries, failures, date boundaries, account isolation, no selection change');
}
run().then(()=>process.env.TEST_DATABASE_URL ? pg() : undefined).catch(e=>{console.error(e);process.exitCode=1;});
