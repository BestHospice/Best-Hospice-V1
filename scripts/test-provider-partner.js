'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createCheckoutHandler, isPartnerPrice } = require('../provider-checkout');
const { buildExecutiveReport, movement, reportWindow } = require('../provider-executive-report');
const { buildProviderCmsQuality } = require('../cms-hospice-quality');
const now = new Date('2026-12-24T15:00:00Z');
const livePrice = 'price_new_partner';
const key = 'besthospice_partner_usd_monthly_150';
const price = { id:livePrice, lookup_key:key, product:'prod_TmVaTiqsfEh4TJ', livemode:true, active:true, billing_scheme:'per_unit', currency:'usd', unit_amount:15000,
  recurring:{interval:'month',interval_count:1,usage_type:'licensed'} };
const email = 'shared@example.invalid';
const provider = { id:'b', name:'Test Hospice', address:'Test Address', email };
function mock({override={}, configured=price, prisma, subscriptions=[], env={}, expectedPrice=livePrice,
  active=[configured],archived=[],product={active:true,livemode:true,id:price.product}}={}) {
  const calls=[],created=[];
  const handler = createCheckoutHandler({
    env: { STRIPE_SUCCESS_URL:'https://example.invalid/ok', STRIPE_CANCEL_URL:'https://example.invalid/cancel', STRIPE_PRICE_ID_VERIFIED:'retired', ...env },
    stripe: { products:{retrieve:async id=>{assert.equal(id,price.product);return product;}},
      prices:{retrieve:async id=>{ assert.equal(id,expectedPrice); return configured; },
        list:async query=>{
          assert.deepEqual(query.lookup_keys,[key]);
          return {data:query.active ? active : archived,has_more:false};
        },
        create:async (...args)=>{created.push(args);return configured;}},
      subscriptions:{list:async()=>({data:subscriptions})},
      checkout:{sessions:{create:async (...args)=>{calls.push(args);return {url:'https://example.invalid'};}}} },
    prisma: prisma || {providerUserProvider:{findUnique:async ({where:{providerUserId_providerId:k}}) =>
      k.providerUserId==='user' && ['a','b'].includes(k.providerId) ? {provider:{ ...provider, ...override, id:k.providerId }} : null}},
    isInternalProvider:p=>p.internalRole!=null
  });
  return {calls, created, run:async(body,params={},providerUserId='user')=>{
    const res={code:200,set(){},status(code){this.code=code;return this;},json(data){this.data=data;return this;}};
    await handler({providerUserId,body,params},res);
    return res.code;
  }};
}
const choice={providerId:'b',plan:'verified'};
test('the selected linked location survives shared email and checkout metadata', async()=>{
  const {run,calls,created}=mock();
  assert.equal(await run({...choice,email,quantity:2,unit_amount:25000,price:'retired'}),200);
  assert.equal(await run({plan:'partner'},{id:'b'}),200);
  const [session, options] = calls[0];
  assert.equal(session.metadata.providerId,'b');
  assert.equal(session.subscription_data.metadata.providerId,'b');
  assert.equal(session.client_reference_id,'b');
  assert.deepEqual(session.line_items,[{price:livePrice,quantity:1}]);
  assert.equal(created.length,0);
  assert.match(session.custom_text.submit.message,/\$150\/month for one location.*notifications for free/);
  assert.equal(options.idempotencyKey,calls[1][1].idempotencyKey);
});
test('first eligible checkouts request one reusable per-location price with a shared creation key',async()=>{
  const {run,created,calls}=mock({active:[]});
  assert.equal(await run(choice),200);
  assert.equal(await run({...choice,providerId:'a'}),200);
  assert.deepEqual(created[0],[{
    product:price.product,lookup_key:key,nickname:'Partner analytics per location',
    currency:'usd',unit_amount:15000,billing_scheme:'per_unit',recurring:price.recurring
  },{idempotencyKey:'create:'+key}]);
  assert.deepEqual(created[0],created[1]);
  assert.notEqual(calls[0][1].idempotencyKey,calls[1][1].idempotencyKey);
});
test('never recreate archived prices, pick ambiguous ones or enroll a blocked location',async()=>{
  for (const config of [{archived:[price]},{active:[price,price]},{product:{id:price.product,livemode:true,active:false}},
    {override:{stripeCustomerId:'cust'},subscriptions:[{status:'active'}]}]) {
    const {run,calls,created}=mock({active:[],...config});
    assert.equal(await run(choice),config.override?409:503);
    assert.equal(created.length,0);
    assert.equal(calls.length,0);
  }
  const invalid=mock({active:[],configured:{...price,unit_amount:25000}});
  assert.equal(await invalid.run(choice),503);
  assert.equal(invalid.calls.length,0);
});
test('no checkout on missing auth, ambiguous or unlinked location, mismatched path/email or retired tier',async()=>{
  const {run,calls}=mock();
  assert.equal(await run(choice,{},null),401);
  assert.equal(await run({email,plan:'verified'}),400);
  assert.equal(await run(choice,{id:'a'}),400);
  assert.equal(await run({...choice,email:'wrong@example.invalid'}),403);
  assert.equal(await run({...choice,providerId:'x'}),403);
  for (const plan of ['5locenterprise','10locenterprise','enterprise','growth','',null,['verified']]) {
    assert.equal(await run({...choice,plan}),400);
  }
  assert.equal(calls.length,0);
});
test('internal, duplicate and unresolved subscriptions cannot proceed', async()=>{
  for (const override of [{internalRole:'cms_reference'},{subscriptionStatus:'active'},{subscriptionStatus:'past_due'},{stripeSubscriptionId:'sub'}]){
    const {run,calls}=mock({override});
    assert.equal(await run(choice),override.internalRole?403:409);
    assert.equal(calls.length,0);
  }
  const {run}=mock({override:{stripeCustomerId:'cust'},subscriptions:[{status:'trialing'}]});
  assert.equal(await run(choice),409);
});
test('only active fixed $150 USD licensed monthly prices can open checkout', async()=>{
  for(const change of [{product:'other'},{id:null},{lookup_key:'other'},{livemode:false},{currency:'eur'},
    {unit_amount:25000},{unit_amount_decimal:'15000.001'},{unit_amount:20000},{active:false},{billing_scheme:'tiered'},{transform_quantity:{}},
    ...[{interval_count:2},{interval:'year'},{usage_type:'metered'},{trial_period_days:7}].map(p=>({recurring:{...price.recurring,...p}}))]){
    const configured={...price,...change};
    assert.equal(isPartnerPrice(configured),false);
    const {run,calls}=mock({configured});
    assert.equal(await run(choice),503);
    assert.equal(calls.length,0);
  }
});
test('sandbox configuration stays separate from live Partner checkout',async()=>{
  for(const name of ['STRIPE_PRICE_ID_PARTNER','STRIPE_PRICE_ID_VERIFIED','STRIPE_PRICE_ID_GROWTH','STRIPE_PRICE_ID']){
    const {run,calls}=mock({
      env:{STRIPE_SECRET_KEY:'sk_test_fixture',STRIPE_PRICE_ID_VERIFIED:undefined,[name]:'fixture'},
      configured:{...price,id:'fixture',livemode:false,product:'fixture'},expectedPrice:'fixture'
    });
    assert.equal(await run(choice),200);
    assert.equal(calls[0][0].line_items[0].price,'fixture');
  }
});
test('months exclude partial periods, reject ambiguous input and roll across years',async()=>{
  assert.equal(reportWindow(now).month,'2026-11');
  assert.equal(reportWindow(now,'2026-01').priorMonth,'2025-12');
  for (const m of ['2026-12','2025-11',['2026-11'],'not-a-month']) assert.equal(reportWindow(now,m),null);
  const report=await buildExecutiveReport({},provider,{now});
  assert.equal(report.activity,null);
  assert.equal(report.cms.status,'disabled');
  assert.ok(!JSON.stringify(report).includes(email));
});
test('unchanged periods and corrected observations are not new reporting periods',()=>{
  const m={provider:{value:12},period:{start:'2025-01-01',end:'2025-12-31'}};
  const old={valueNumeric:12,periodStart:new Date('2025-01-01'),periodEnd:new Date('2025-12-31')};
  assert.equal(movement(m,old).kind,'repeated');
  assert.equal(movement(m,{...old,valueNumeric:11}).kind,'revised');
  assert.equal(movement(m,null).kind,'unavailable');
  assert.equal(movement(m,{...old,periodStart:new Date('2024-01-01')}).kind,'different');
});

const db = process.env.TEST_DATABASE_URL;
test('Postgres: provider-scoped referrals, retries, verified hospice ranks and history', {skip:!db}, async()=>{
  const url=new URL(db);
  assert.ok(url.hostname==='127.0.0.1' && url.pathname.includes('_test'));
  const {PrismaClient}=require('@prisma/client');
  const prisma=new PrismaClient({datasources:{db:{url:db}}});
  const rollback=new Error('rollback synthetic data');
  try {
    await prisma.$transaction(async tx=>{
      const address={address:'Demo',city:'Test',state:'ZZ',zip:'91001'};
      for(const id of ['a','b','c']) await tx.provider.create({data:{id,name:'Demo',email,...address,lat:0,lon:0,serviceRadiusKm:15}});
      await tx.providerUser.create({data:{id:'user',email,passwordHash:'unused',links:{create:[{providerId:'a'},{providerId:'b'}]}}});
      const {run,calls}=mock({prisma:tx});
      assert.equal(await run(choice),200);
      assert.equal(calls[0][0].metadata.providerId,'b');
      assert.equal(await run({...choice,providerId:'c'}),403);
      for(const [id,date,p,statuses] of [
        ['oct','2026-10-31T23:59:59Z','b',['sent']],['nov','2026-11-01','b',['failed','sent','sent']],
        ['missing','2026-11-02','b',['failed']],['other','2026-11-02','a',['sent']],['dec','2026-12-01','b',['sent']]]){
        await tx.lead.create({data:{id,zip:'91001',submittedBy:'synthetic',firstName:'DoNotExpose',createdAt:new Date(date)}});
        for(const status of statuses){
          await tx.leadNotification.create({data:{providerId:p,leadId:id,status}});
          await tx.providerImpression.create({data:{providerId:p,leadId:id,zip:'91001'}});
        }
      }
      await tx.leadOutcome.create({data:{providerId:'b',leadId:'nov',status:'admitted'}});
      const opts={quality:buildProviderCmsQuality,funnel:true,now};
      const unlinked=await buildExecutiveReport(tx,provider,opts);
      assert.equal(unlinked.cms.status,'unavailable');
      assert.deepEqual(unlinked.activity.current,{matched:2,sent:1,failed:1,admitted:1,closed:0,contacted:0,pending:0});
      assert.equal(unlinked.activity.prior.pending,1);
      assert.ok(!JSON.stringify(unlinked).includes('DoNotExpose'));
      const source='cms_hospice', code='H_012_02_OBSERVED';
      await tx.providerExternalIdentity.create({data:{providerId:'b',source,externalId:'T00000',identifierType:'ccn',verifiedAt:now,verifiedBy:'test',confidence:1}});
      for(const [id,releaseKey] of [['old','2026-08-01'],['new','2026-11-01']]){
        await tx.cmsRelease.create({data:{id,source,releaseKey,capturedAt:now,datasetCount:1}});
      }
      await tx.cmsMeasureDefinition.create({data:{source,measureCode:code,cmsMeasureName:'Gaps',shortLabel:'Gaps',dimension:'careIndex',family:'hci_indicator',valueKind:'percent',direction:'lower_better',unitLabel:'%',decimals:1,surfaced:true}});
      for(const [i,value] of [7,1,2,3,4,7,null].entries()){
        const facilityId='f'+i;
        const base={source,firstSeenReleaseId:'old',lastSeenReleaseId:'new'};
        await tx.cmsFacility.create({data:{id:facilityId,...base,ccn:'T0000'+i,name:'Demo '+i,...address}});
        await tx.cmsFacilityServiceArea.create({data:{...base,facilityId,zip:address.zip}});
        for(const releaseId of i ? ['new'] : ['new','old']){
          const year=releaseId==='new'?2025:2024;
          const v=releaseId==='new'?value:8;
          await tx.cmsFacilityMeasure.create({data:{source,facilityId,releaseId,measureCode:code,valueNumeric:v,valueRaw:String(v),suppressed:v==null,footnoteCodes:[],periodStart:new Date(year+'-01-01'),periodEnd:new Date(year+'-12-31')}});
        }
      }
      const {cms}=await buildExecutiveReport(tx,provider,opts);
      assert.equal(cms.status,'ok');
      assert.deepEqual(cms.priorities,[code]);
      const m=cms.measures[0];
      assert.equal(m.peer.rank,5);
      assert.equal(m.peer.ties,1);
      assert.equal(m.peer.total,5);
      assert.equal(m.change.kind,'newer');
      assert.equal(m.change.previous.value,8);
      await tx.cmsFacilityMeasure.updateMany({where:{facilityId:'f4'},data:{suppressed:true,valueNumeric:null}});
      const sparse=await buildExecutiveReport(tx,provider,opts);
      assert.equal(sparse.cms.measures[0].peer,undefined);
      assert.deepEqual(sparse.cms.priorities,[]);
      throw rollback;
    },{timeout:15000});
  } catch (err) {
    if (err !== rollback) throw err;
  } finally { await prisma.$disconnect(); }
});
