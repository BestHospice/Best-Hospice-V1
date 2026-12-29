// Exercise the release webhook with synthetic Stripe events and captured writes.
// No credentials, network, provider accounts or live Stripe actions.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const {PROVIDER_MONTHLY_RATE} = require('../provider-checkout');
const code = fs.readFileSync('server.js','utf8');
const amounts = code.slice(code.indexOf('const subscriptionPeriodEnd ='),code.indexOf('const SUBSCRIPTION_ON_STATUSES'));
const webhook = code.slice(code.indexOf("app.post('/api/stripe/webhook'"), code.indexOf('app.use(express.json());'));
let handle;
const writes = [];
const subs = new Map();
vm.runInNewContext(amounts+webhook,{
  app:{post:(_path,_parser,handler)=>{handle=handler;}}, express:{raw:()=>{}},
  stripeWebhookSecrets:()=>['fixture'],ensureProviderStripeColumns:async()=>{},
  stripe:{webhooks:{constructEvent:event=>event},subscriptions:{retrieve:async id=>subs.get(id)}},
  prisma:{$executeRawUnsafe:async(sql,...values)=>writes.push({sql,values})},
  logAdminAction:async()=>{},hashIp:()=>'', console
});
async function simulate(type,object){
  const count = writes.length;
  let received;
  await handle({headers:{},body:{type,data:{object}}},{json:result=>{received=result.received;}});
  assert.equal(received,true);
  assert.equal(writes.length,count+1);
  const {sql,values}=writes.at(-1);
  assert.doesNotMatch(sql,/receiveClientLeads|billingMode|serviceZipCodes|planTier/);
  return {sql,values};
}
(async()=>{
  for(const cents of [PROVIDER_MONTHLY_RATE*100,25000]){
    const office = 'sample-'+cents;
    const sub = {id:'sub-'+office,metadata:{providerId:office},customer:'customer-'+office,
      status:'active',items:{data:[{current_period_end:1800000000,price:{unit_amount:cents,recurring:{interval:'month'}}}]}};
    subs.set(sub.id,sub);
    const purchase = await simulate('checkout.session.completed',{metadata:sub.metadata,customer:sub.customer,subscription:sub.id});
    assert.deepEqual(purchase.values.slice(4),[cents,office]);
    sub.items.data[0].current_period_end += 30*86400;
    for(const [type,status] of [['invoice.payment_failed','past_due'],['invoice.paid','active']]){
      sub.status=status;
      const bill = await simulate(type,{subscription:sub.id});
      assert.equal(bill.values[2],status);
      assert.equal(bill.values[3].getTime()/1000,sub.items.data[0].current_period_end);
      assert.deepEqual(bill.values.slice(4),[cents,office]);
    }
    const end = await simulate('customer.subscription.deleted',sub);
    assert.match(end.sql,/subscriptionStatus" = 'canceled'/);
    assert.deepEqual(end.values,[office]);
  }
  console.log('PASS: simulated new and legacy rates, payment failure, renewal and cancellation without changing referral eligibility');
})().catch(e=>{console.error(e);process.exitCode=1;});
