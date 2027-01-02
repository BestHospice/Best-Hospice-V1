'use strict';
const assert=require('node:assert/strict');
const {test}=require('node:test');
const {review,comparisons,taskSummary}=require('../partner-review');
const now=new Date('2027-01-02T14:00:00Z');
const p={id:'north',name:'Example',address:'Sample Street',city:'Town',state:'AZ'};
const ctx={providerId:p.id,provider:p,access:{limited:false}};
const period={start:'2024-01-01',end:'2025-12-31'};
const make=(measureCode,value,median,lower=false)=>({measureCode,shortLabel:measureCode,period,direction:lower?'lower_better':'higher_better',
  unitLabel:'%',comparisonAllowed:true,provider:{published:true,suppressed:false,value},favorable:lower?value<median:value>median,
  peers:{median,comparableCount:12,higherThanProvider:value<median?9:3,lowerThanProvider:value<median?3:9,equalToProvider:0},
  overlapChecks:[{minSharedZips:2,median,comparableCount:7}]});
const code='H_011_01_OBSERVED';
const gap=make(code,64,73),strength=make('RECOMMEND_TBV',91,84);
const q={status:'resolved',facility:{ccn:'P00001',source:'cms_hospice',name:'Example'},freshness:{qualityRelease:{releaseKey:'2026-11-05'}},
  measures:[gap,strength,make('H_012_02_OBSERVED',8,5,true)]};
const market=async()=>({...q,competitors:[{ccn:'P00002',name:'One',sharedZipCount:2},{ccn:'P00003',name:'Two',sharedZipCount:1}]});
const db={$queryRaw:async()=>[],qualityTask:{findMany:async()=>[]}};
const full={quality:async()=>q,now,access:{full:true}};
test('paired signals, opposite-direction measure, held, missing and unstable comparisons',async()=>{
 const r=await review(db,ctx,full);
 assert.equal(r.contrast,'RECOMMEND_TBV');
 assert.equal(r.month,'2026-12');
 assert.match(r.rows.find(m=>m.code===code).action.title,/backup/);
 assert.equal(r.rows.find(m=>m.lower).kind,'Investigate');
 const shaky={...gap,overlapChecks:[{minSharedZips:2,median:59,comparableCount:7}]};
 const suppressed={...gap,provider:{...gap.provider,suppressed:true}};
 for (const m of [shaky,suppressed,{...gap,overlapChecks:[]},{...gap,peers:{median:12,comparableCount:3}}]){
  const s=await review(db,ctx,{...full,quality:async()=>({...q,measures:[m]})});
  assert.equal(s.gapCount,0);assert(!s.rows.some(v=>v.action));
 }
 const s=await review(db,ctx,{...full,quality:async()=>({...q,measures:[gap,{...strength,period:{...period,start:'2023-01-01'}}]})});
 assert(!s.contrast);
 assert.equal((await review(db,ctx,{...full,quality:null})).rows.length,0);
 const withTask={...db,qualityTask:{findMany:async()=>[{code,status:'planned',due:'2027-01-01',recipient:'staff@example.invalid',snapshot:{taskKey:'custom',title:'DO NOT EXPOSE'}}]}};
 const open=await review(withTask,ctx,full);
 assert(!open.rows.find(m=>m.code===code).action);assert(open.tasks[0].late);
 assert(!/DO NOT EXPOSE|staff@example/.test(JSON.stringify(open)));
 const limited=await review(withTask,{...ctx,access:{limited:true}},{...full,access:{limited:true,full:true}});
 assert.equal(limited.tasks.length,0);assert(!limited.rows.some(m=>m.action));
 assert.equal(taskSummary([{status:'completed',due:'2026-12-31',progress:[{after:[3,5]}]}],now)[0].late,false);
});
test('named peers must match the exact reporting window and location',async()=>{
 const x={measureCode:code,valueNumeric:0,ccn:'P00002',periodStart:new Date(period.start),periodEnd:new Date(period.end)};
 const mock={$queryRaw:async()=>[x,{...x,periodStart:new Date('2023-01-01'),ccn:'P00003'}]};
 const rows=[{code,period}];
 const peers=await comparisons(mock,ctx,q.facility,rows,market);
 assert.equal(peers.length,1);assert.equal(peers[0].scores[code],0);
 assert.deepEqual(await comparisons(mock,ctx,{ccn:'x'},rows,market),[]);
});

test('an unpaid office and active subscriber have identical review access, scoped to the signed-in office',async()=>{
 const routes={}, auth=()=>{};
 const app={get:(k,guard,fn)=>{assert.equal(guard,auth);routes[k]=fn}};
 require('../partner-review').registerReview(app,{db,auth,context:async(user,scope,office)=>{
   assert.equal(scope,'analytics');
   if(office!=='north')return null;
   return {...ctx,provider:{...p,subscriptionStatus:user}};
 },quality:full.quality});
 async function request(user,office,month) {
   const res={set(k,v){assert.equal(k,'Cache-Control');assert.match(v,/no-store/)},status(n){this.code=n;return this},json(d){this.value=d}};
   await routes['/api/provider/business-review']({providerUserId:user,get:()=>office,query:{month}},res);
   return res;
 }
 const unpaid=await request('unpaid','north');
 assert(unpaid.value.access.full && unpaid.value.rows.length);
 assert.deepEqual(unpaid.value,(await request('active','north')).value);
 assert.equal((await request('active','south')).code,401);
 assert.equal((await request('active','north','invalid')).code,400);
});
