'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {buildDemand,readDemand,registerDemand} = require('../admin-demand');
const {rank} = require('../admin-demand-view');
const now=Date.parse('2026-12-29T15:00:00Z');
const at=n=>new Date(now-n*86400000);
const request=(phone,zip='30303',age=1,extra={})=>({zip,contactPhone:phone,createdAt:at(age),timeline:'Hospice Care | Urgently (within days)',...extra});
const provider={email:'office@example.invalid',name:'Home',lat:33.75,lon:-84.39,internalRole:null,receiveClientLeads:true,careType:'home',serviceRadiusKm:30};
const providers=[provider, {...provider,careType:'hospice',name:'Paused',receiveClientLeads:false},
  {...provider,careType:'hospice',name:'Reference',internalRole:'cms_reference'},
  {...provider,careType:'hospice',name:'Explicit',serviceZipCodes:'02108'}];
const requests=[
 request('202-555-0200','30303',14,{contactEmail:'ONE@sample.test'}),
 request('+1 202 555 0200','30303',4,{contactEmail:'two@sample.test'}),
 request('2025550202','30303',2,{contactEmail:'one@sample.test'}),
 request(null,'30303',1,{contactEmail:' TWO@sample.test ',firstChannel:'google_paid'}),
 request('2025550203','30303',5,{timeline:'Home Care | Within a month'}),
 request('2025550204','30303',8,{timeline:'Just researching'}),
 request('2025550205','30303',2,{firstChannel:'google_organic'}),
 request('2025550206','30303',2),
 request('2025550207','30303',2),
 request('2025550208','30303',2),
 request('2025550200','02108'),
 request('2025550213','35205',31),
 request('2025550214','35205',90),
 request('2025550215','35205',91),
 request(null,'96813',2,{contactEmail:'me@me.com'}),
 request('2025550217','96813',9),
 request('0000000000'),request('2025550101'),request(null,'00000'),request(null,'abcd'),
 request('2025550218','99999')
];
const leads=['bad','failed','sent','earlier'].map((key,i)=>({
 zip:'30303',clientPhone:'202555020'+(i+5),createdAt:at(key==='earlier'?5:1),
 notifications:[{status:key==='failed'?'failed':'sent'}],adminStatus:key==='bad'?'bad_lead':null
}));
const data=buildDemand({requests,leads,providers,now,days:90});
assert.deepEqual(data.totals,{submissions:20,tests:1,invalid:4,repeats:3,flagged:1,later:1,review:4,gap:6});
assert.doesNotMatch(JSON.stringify(data),/@|202555|sample.test|contactPhone|serviceZipCodes|latitud|clientEmail|Just researching/);
const ranked=rank(data.areas);
assert.equal(ranked.rows[0].zip,'30303');
assert.equal(ranked.rows[0].urgent,3);
assert.equal(ranked.rows[0].paid,1);
assert.equal(ranked.rows[0].total,3);
assert.equal(ranked.rows[1].zip,'96813');
assert.equal(ranked.rows[2].zip,'35205');
assert.equal(rank(data.areas,{service:'home'}).rows.length,0);
assert.equal(rank(data.areas,{service:'home',tab:'review'}).rows[0].total,1);
assert.equal(rank(data.areas,{tab:'later'}).rows[0].total,1);
assert.equal(rank(data.areas,{tab:'review',state:'MA',query:'021'}).rows[0].counts.hospice,1);
assert.equal(rank(data.areas,{tab:'review',query:'atlanta',service:'unspecified'}).rows.length,1);
assert.equal(rank(data.areas,{state:'NY'}).rows.length,0);
assert.equal(rank(data.areas,{service:'hospice',query:'aTlanTa'}).rows.length,1);
assert.equal(rank(data.areas,{tab:'review',query:'99999'}).rows[0].counts,null);
assert.equal(buildDemand({requests:[],leads:[],providers:[],now,days:30}).areas.length,0);
// One ZIP can contain all three age bands. Count a repeat only in its newest band.
const mixed = buildDemand({requests:[
  request('2025550220','30303',18),request('2025550220','30303',3),
  request('2025550221','30303',4),request('2025550222','30303',7),
  request('2025550223','30303',8),request('2025550224','30303',28),
  request('2025550225','35205',5),request('2025550226','35205',6),request('2025550227','35205',4)
],leads:[],providers:[],now,days:90});
const all=rank(mixed.areas);
assert.equal(all.rows[0].zip,'30303');
assert.deepEqual(all.rows[0].byAge,{immediate:1,confirm:2,historical:2});
assert.deepEqual(all.ageTotals,{immediate:1,confirm:5,historical:2});
assert.equal(mixed.totals.repeats,1);
const history=rank(mixed.areas,{age:'historical'});
assert.equal(history.rows.length,1);
assert.equal(history.rows[0].latest,+at(8));
assert.equal(history.rows[0].urgent,0);
assert.equal(history.rows[0].total,2);
assert.equal(rank(mixed.areas,{age:'confirm'}).rows[0].zip,'35205');
assert.equal(rank(mixed.areas,{age:'immediate',state:'AL'}).rows.length,0);
assert.equal(rank(mixed.areas,{age:'confirm',query:'30303'}).rows[0].total,2);
assert.equal(rank(data.areas,{tab:'later',age:'historical'}).rows.length,0);
assert.equal(rank(data.areas,{tab:'review',age:'confirm',service:'home'}).rows[0].total,1);
const html=fs.readFileSync('admin-main.html','utf8');
assert.equal((html.match(/id="demand-panel"/g)||[]).length,1);
assert.ok(html.includes("window.__adminPanelInit['Unserved demand']"));
const source=fs.readFileSync('server.js','utf8');
assert.ok(source.includes("require('./admin-demand').registerDemand(app, prisma, hasAdminAccess);"));
async function run(){
 let handler,allowed=false,reads=0;
 const db={waitlistRequest:{findMany:async()=>{reads++;return [];}}};
 registerDemand({get:(route,h)=>{assert.equal(route,'/api/admin/main/unserved-demand');handler=h;}},db,
    (_,scopes)=>{assert.deepEqual(scopes,['main']);return allowed;});
 const response={set:(key,value)=>assert.match(value,/no-store/),status(code){this.code=code;return this;},json(data){this.data=data;}};
 await handler({query:{}},response);assert.equal(response.code,401);assert.equal(reads,0);
 allowed=true;
 for(const days of ['0','91','', ['90'],'366','-3']) {
   await handler({query:{days}},response);assert.equal(response.code,400);assert.equal(reads,0);
 }
 await handler({query:{}},response);assert.equal(response.data.days,90);assert.equal(reads,1);
 db.waitlistRequest.findMany=async()=>{throw Error('sensitive content');};
 await handler({query:{days:'30'}},response);assert.equal(response.code,500);assert.doesNotMatch(JSON.stringify(response.data),/sensitive/);
 console.log('PASS: admin access, no-store, disclosure, repeat contacts, exclusions, ranking, recency, coverage, tests, unknowns and filters');
 if (!process.env.DEMAND_TEST_DB) return;
 const url=new URL(process.env.DEMAND_TEST_DB);
 assert.equal(url.hostname,'localhost');assert.equal(url.port,'55491');assert.equal(url.pathname,'/postgres');
 assert.match(url.searchParams.get('host'),/^\/private\/tmp\/bh-portal\.[a-zA-Z0-9]+$/);
 const {PrismaClient}=require('@prisma/client');
 const prisma=new PrismaClient({datasources:{db:{url:url.href}}});
 try {
   assert.equal(await prisma.waitlistRequest.count(),0);
   await prisma.waitlistRequest.createMany({data:requests});
   await prisma.provider.create({data:{...provider,id:'home',address:'Example',zip:'30303',city:'Atlanta',state:'GA'}});
   for (const lead of leads) {
     const {notifications,...fields}=lead;
     await prisma.lead.create({data:{...fields,submittedBy:'other',notifications:{create:notifications.map(x=>({...x,providerId:'home'}))}}});
   }
   const report=await readDemand(prisma,90,now);
   assert.deepEqual(report.totals,{...data.totals,gap:7,review:3});
   assert.equal((await readDemand(prisma,30,now)).totals.gap,5);
   assert.equal(await prisma.waitlistRequest.count(),requests.length);
   assert.equal(await prisma.notificationJob.count(),0);
   console.log('PASS: PostgreSQL request rollup, later sent vs failed, no mutations or queued messages');
 }finally{await prisma.$disconnect();}
}
run().catch(e=>{console.error(e);process.exitCode=1;});
