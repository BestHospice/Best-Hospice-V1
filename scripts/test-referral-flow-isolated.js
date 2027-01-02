// Runs production route and worker code with a disposable local DB and captured transport.
const fs=require('fs'),vm=require('vm'),assert=require('node:assert/strict'),crypto=require('crypto');
const {PrismaClient}=require('@prisma/client');
const url=process.env.TEST_DATABASE_URL;
if(!url)throw Error('TEST_DATABASE_URL required');
const parsed=new URL(url);
if(!['localhost','127.0.0.1'].includes(parsed.hostname)||parsed.pathname!='/bh_referral_flow_test_20261208')throw Error('Only the dedicated local test DB is allowed');
const prisma=new PrismaClient({datasources:{db:{url}}});
const source=fs.readFileSync(require('path').join(__dirname,'../server.js'),'utf8');
const routes={},captured=[];let failSend=false;
const ctx={console,Date,Set,Map,Number,String,Array,Math,parseInt,EMAIL_ENABLED:true,prisma,uuid:crypto.randomUUID,
 ...require('../care-contact'), ...require('../consumer-lead-eligibility'),rateLimit:()=>{},requireProviderAuth:()=>{},
 app:{post:(p,...handlers)=>routes[p]=handlers.at(-1),get:(p,...handlers)=>routes[p]=handlers.at(-1)},
 ensureJobLeadTable:async()=>{},ensureWaitlistTable:async()=>{},coverageAttribution:()=>({}),
 resolveConsumerLocation:async zip=>({zip,lat:21.3179,lon:-157.8521}),
 toSubmittedBy:v=>v||'Self',buildClientName:(a,b)=>`${a} ${b}`.trim(),relationshipLabel:v=>v,
 saveLeadAttribution:async()=>{},logAdminAction:async()=>{},hashIp:()=>'',
 LEAD_STATUS_NUDGE_ENABLED:false,
 uniqueEmails:xs=>[...new Set(xs.filter(Boolean))],smsEnabled:()=>false,
 sendUnmatchedRequestAlert:async(...args)=>captured.push({coverage:args}),
 sendProviderNotifications:async args=>{captured.push(args);return [{email:args.providers[0].email,status:failSend?'failed':'sent',messageId:failSend?null:'synthetic-message',error:failSend?'Synthetic transport failure':null}];},
 getProviderContext:async id=>({providerId:id}),normalizeLeadOutcomeStatus:v=>v||'new',leadOutcomeLabel:v=>v};
vm.createContext(ctx);
vm.runInContext(source.match(/const PUBLIC_PROVIDER_WHERE = .*;/)[0],ctx);
for(const path of ['/api/notify','/api/provider/leads','/api/search/providers']){
 const start=source.indexOf(`app.${path==='/api/notify'?'post':'get'}('${path}'`);
 const end=source.indexOf('\n});',start)+4;
 assert.ok(start>0&&end>start);vm.runInContext(source.slice(start,end),ctx);
}
const start=source.indexOf('async function processNotificationJob('),end=source.indexOf('\n}',start)+2;
vm.runInContext(source.slice(start,end),ctx);
const response=()=>({code:200,setHeader(){},status(n){this.code=n;return this;},json(v){this.body=v;return this;}});
async function notify(email,ids=['near','far','internal','off'],careScope){const res=response();await routes['/api/notify']({body:{careScope,zip:'96813',answers:{timeline:'Testing only',contactEmail:email,contactPhone:'(205) 555-0100'},providers:ids.map(id=>({id,email:'forged@example.invalid'}))},headers:{},ip:'127.0.0.1'},res);assert.equal(res.code,200);return res.body;}
async function dashboard(id,query={}){const res=response();await routes['/api/provider/leads']({providerUserId:id,query:{since:'2026-01-01',...query},ip:'127.0.0.1'},res);assert.equal(res.code,200);return res.body;}
(async()=>{try{
 await prisma.$executeRawUnsafe('TRUNCATE TABLE "Provider", "Lead", "NotificationJob" CASCADE');
 for(const [id,extra] of [['near',{careType:'hospice'}],['far',{lat:33.4,lon:-112}],['internal',{internalRole:'cms_reference'}],['off',{receiveClientLeads:false}]])await prisma.provider.create({data:{id,name:`Synthetic ${id}`,email:`${id}@example.invalid`,address:'Synthetic address',city:'Test',state:'HI',zip:'96813',lat:21.3179,lon:-157.8521,serviceRadiusKm:60,billingMode:'free',...extra}});
 const result=await notify();assert.equal(result.notified,1);assert.equal(result.queued,true);
 let jobs=await prisma.notificationJob.findMany();assert.equal(jobs.length,1);assert.equal(jobs[0].providerId,'near');assert.equal(jobs[0].payload.providerEmail,'near@example.invalid');
 assert.deepEqual(Object.keys(jobs[0].payload).sort(), ['notificationType','providerEmail','providerEmails','providerPhone']);
 assert.equal((await notify()).deduplicated,true);
 assert.equal(await prisma.notificationJob.count(),1);
 assert.equal((await dashboard('near')).total,0);
 const sms=[];
 ctx.smsEnabled=()=>true;
 ctx.sendProviderSms=async (_,body)=>sms.push(body);
 // An older queued job may still contain sensitive values.
 await ctx.processNotificationJob({...jobs[0],payload:{...jobs[0].payload,providerPhone:'dummy',clientName:'Private',clientZip:'96813'}});
 assert.equal(sms.length,1);
 assert.match(sms[0],/sign in/);
 assert.doesNotMatch(JSON.stringify([sms,captured]), /Private|96813|555-0100/);
 ctx.smsEnabled=()=>false;
 assert.equal((await prisma.notificationJob.findUnique({where:{id:jobs[0].id}})).status,'sent');
 const rows=await prisma.leadNotification.findMany();assert.equal(rows.length,1);assert.equal(rows[0].status,'sent');
 assert.equal((await dashboard('near')).leads[0].leadId,result.leadId);
 for(const id of ['far','internal','off'])assert.equal((await dashboard(id)).total,0);
 assert.equal((await prisma.provider.findUnique({where:{id:'near'}})).leadCount,1);
 console.log('PASS: real database matching, queue, server-owned recipient, notification record, provider counter, dashboard visibility and provider isolation');
 failSend=true;const failed=await notify('synthetic-failure@example.invalid');const job=await prisma.notificationJob.findFirst({where:{leadId:failed.leadId}});await ctx.processNotificationJob(job);
 assert.equal((await prisma.notificationJob.findUnique({where:{id:job.id}})).status,'failed');
 assert.equal((await prisma.provider.findUnique({where:{id:'near'}})).leadCount,1);
 assert.equal((await prisma.leadNotification.findFirst({where:{leadId:failed.leadId}})).status,'failed');
 console.log('PASS: transport failure recorded without increasing sent-lead count');
 assert.ok((await dashboard('near')).leads.some(l=>l.leadId===failed.leadId), 'An email transport failure does not hide a matched request from the provider');
 assert.equal(captured.length,2);
 // Use real request, queue, worker and dashboard handlers with captured mail.
 failSend=false;
 const fixture=await prisma.provider.findUnique({where:{id:'near'}});
 const sameArea=['active','trialing','past_due','unpaid','canceled','incomplete'];
 for(const status of sameArea){
   await prisma.provider.create({data:{...fixture,id:status,name:status,email:status+'@example.invalid',
     leadCount:0,billingMode:'billed',subscriptionStatus:status}});
 }
 const search=async()=>{
   const res=response();
   await routes['/api/search/providers']({},res);
   assert.equal(res.code,200);
   return res.body.providers;
 };
 const visible=await search();
 assert.deepEqual(visible.map(p=>p.id).sort(),['near','far',...sameArea].sort());
 assert.ok(visible.every(p=>!('planTier' in p || 'billingMode' in p || 'subscriptionStatus' in p)));
 // One provider loses payment, another renews while opted out. Neither
 // subscription event can change who is visible or their display order.
 await prisma.provider.update({where:{id:'near'},data:{billingMode:'billed',subscriptionStatus:'past_due'}});
 await prisma.provider.update({where:{id:'off'},data:{billingMode:'billed',subscriptionStatus:'active'}});
 assert.deepEqual(await search(),visible);
 await prisma.provider.update({where:{id:'near'},data:{billingMode:'free',subscriptionStatus:null}});
 console.log('PASS: identical search list and order after payment failure and renewal, opt-out preserved');
 const batch=await notify('equal-access@example.invalid',['near','far','internal','off',...sameArea]);
 const queued=await prisma.notificationJob.findMany({where:{leadId:batch.leadId}});
 assert.deepEqual(queued.map(j=>j.providerId).sort(),['near',...sameArea].sort());
 assert.equal(new Set(queued.map(j=>j.runAt.getTime())).size,1);
 for(const job of queued){
   await ctx.processNotificationJob(job);
   assert.ok((await dashboard(job.providerId)).leads.some(r=>r.leadId===batch.leadId));
 }
 assert.equal(captured.length,2+queued.length);
 console.log('PASS: free, paid, trial, past-due, unpaid, canceled and incomplete accounts share one queue time and dashboard access');
 await prisma.provider.create({data:{id:'onlyHome',name:'Synthetic home care',email:'home@example.invalid',address:'Synthetic address',city:'Test',state:'HI',zip:'96813',careType:'home',serviceRadiusKm:60,serviceZipCodes:'96813',lat:21.3179,lon:-157.8521}});
 for(const [scope,expected] of [['hospice',['near']],['home',['onlyHome']],['any',['near','onlyHome']]]){
   const response=await notify(scope+'@example.invalid',['onlyHome','near'],scope);
   assert.ok(response.leadId);
   const jobs=await prisma.notificationJob.findMany({where:{leadId:response.leadId}});
   assert.deepEqual(jobs.map(j=>j.providerId).sort(),expected);
 }
 console.log('PASS: server narrows even a mixed list of requested recipients by care selection');
 const before=await dashboard('near');
 assert.ok(before.leads.every(l=>l.intent==='standard'));
 async function submitDetails(answers){
   const res=response();
   await routes['/api/notify']({body:{mode:'details',leadId:batch.leadId,zip:'96813',answers,providers:[{id:'near'}]},headers:{},ip:'127.0.0.1'},res);
   assert.equal(res.code,200);
 }
 await submitDetails({relationship:'other'});
 assert.equal((await dashboard('near')).intentCounts.high_intent,0);
 const complete={relationship:'other',careType:['Not sure']};
 await submitDetails(complete);
 const pending=await dashboard('near',{intent:'high_intent',limit:'1'});
 assert.equal(pending.total,1);
 assert.equal(pending.leads[0].leadId,batch.leadId);
 assert.equal(pending.leads[0].intent,'high_intent');
 assert.equal((await dashboard('active')).intentCounts.high_intent,0);
 await submitDetails(complete);
 failSend=true;
 for(const job of await prisma.notificationJob.findMany({where:{leadId:batch.leadId,providerId:'near',status:'pending'}})){
   if(job.payload.additionalDetailsCompleted) await ctx.processNotificationJob(job);
 }
 const standard=await dashboard('near',{intent:'standard',limit:'1'});
 assert.equal(standard.total,before.total-1);
 assert.equal(standard.leads[0].intent,'standard');
 assert.equal(standard.intentCounts.all,before.total);
 assert.equal(standard.intentCounts.high_intent,1);
 assert.equal(standard.intentCounts.standard,standard.total);
 assert.equal((await dashboard('near',{intent:'high_intent',page:'2',limit:'1'})).leads.length,0);
 assert.equal(await prisma.notificationJob.count({where:{leadId:batch.leadId,providerId:'near',status:'failed'}}),2);
 // Simulate a historical follow-up accepted before the completion flag existed.
 const legacy={leadId:batch.leadId,providerId:'active',status:'sent',runAt:new Date()};
 await prisma.notificationJob.create({data:{...legacy,payload:{notificationType:'details',jobType:'lead_status_nudge'}}});
 assert.equal((await dashboard('active')).intentCounts.high_intent,0);
 await prisma.notificationJob.create({data:{...legacy,payload:{notificationType:'details'}}});
 assert.equal((await dashboard('active')).intentCounts.high_intent,1);
 console.log('PASS: follow-up submission, incomplete form, overlapping locations, retries, delivery failures and pagination');
 // Simulate an old provider with one pre-prompt request, one initial-only
 // request and one recorded follow-up, all outside the recent date window.
 const providerId='onlyHome';
 const old=new Date('2026-01-20T12:00:00Z'), spring=new Date('2026-03-08T12:00:00Z');
 for(const leadId of [result.leadId,failed.leadId,batch.leadId]){
   await prisma.leadNotification.create({data:{leadId,providerId,createdAt:leadId===result.leadId?old:spring,status:'sent'}});
   const record={leadId,providerId,runAt:spring,status:'sent'};
   if(leadId===result.leadId) continue;
   await prisma.notificationJob.create({data:{...record,payload:{notificationType:'initial'}}});
   if(leadId===batch.leadId) await prisma.notificationJob.create({data:{...record,payload:{notificationType:'details'}}});
 }
 const history=await dashboard(providerId,{since:'all',limit:'1'});
 assert.equal(history.total,3);
 assert.equal(history.leads.length,1);
 for(const type of ['high_intent','standard','unknown']) assert.equal(history.intentCounts[type],1);
 assert.equal((await dashboard(providerId,{since:'all',intent:'unknown'})).leads[0].leadId,result.leadId);
 assert.equal((await dashboard(providerId,{since:'2026-02-01'})).total,2);
 assert.equal((await dashboard(providerId,{since:'2026-12-01'})).total,0);
 console.log('PASS: all-time history includes unmarked records, prior two-step requests, counts before pagination and date filtering');
 const n=captured.length;
 const unmatched=await notify('fiction@example.invalid',['internal']);
 assert.ok(unmatched.waitlisted&&unmatched.notified===0);
 assert.equal(captured.length,n+1);assert.equal(captured.at(-1).coverage.length,0);
 const entry=await prisma.waitlistRequest.findFirst({where:{contactEmail:'fiction@example.invalid'}});
 assert.equal(entry.contactPhone,'(205) 555-0100');
 console.log('PASS: no eligible provider saves the contact and sends one alert without arguments');
 ctx.EMAIL_ENABLED=false;
 const offline=await notify('offline@example.invalid',['internal']);
 assert.ok(offline.waitlisted&&offline.notified===0);
 assert.equal(captured.length,n+1);
 assert.equal(await prisma.waitlistRequest.count({where:{contactEmail:'offline@example.invalid'}}),1);
 console.log('PASS: an unmatched fallback is retained if mail is disabled');
 console.log('No network transport used. Production untouched.');
 }finally{await prisma.$disconnect();}})().catch(e=>{console.error(e);process.exitCode=1;});
