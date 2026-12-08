const assert = require('node:assert/strict');
const { registerInternalNotificationTest } = require('../internal-notification-test');
async function scenario({ auth=true, geo=true, fail=false, id='internal', header='1' }={}) {
 const routes={}, sends=[], audits=[]; let filter;
 registerInternalNotificationTest({get:(u,f)=>routes.get=f,post:(u,f)=>routes.post=f}, {
  authorized:()=>auth, prisma:{provider:{findMany:async q=>{filter=q.where;return [{id:'internal',name:'Test <location>',city:'Honolulu',zip:'96813',internalRole:'cms_reference'}];}}},
  geocode:async()=>geo?{label:'Honolulu'}:null,
  send:async(...args)=>{sends.push(args);if(fail)throw Error('offline');},audit:async(...args)=>audits.push(args)
 });
 const req={body:{providerId:id,recipient:'real-provider@example.org'},get:()=>header};
 const res={code:200,status(n){this.code=n;return this;},json(v){this.body=v;return this;}};
 await routes.post(req,res); return {res,sends,audits,filter,routes,req};
}
(async()=>{
 assert.equal((await scenario({auth:false})).res.code,401);
 assert.equal((await scenario({header:''})).res.code,400);
 const wrong=await scenario({id:'real'});assert.equal(wrong.res.code,400);assert.equal(wrong.sends.length,0);
 const missing=await scenario({geo:false});assert.equal(missing.res.code,502);assert.equal(missing.sends.length,0);
 const good=await scenario();assert.equal(good.sends[0][0],'crawfordoutland12@gmail.com');
 assert.deepEqual(good.filter,{state:'HI',internalRole:{not:null}});
 assert.equal(good.res.body.status,'accepted_by_email_service');assert.equal(good.audits.length,1);
 assert.ok(good.sends[0][2].includes('&lt;location&gt;'));
 await good.routes.post(good.req,good.res);assert.equal(good.res.code,429);assert.equal(good.sends.length,1);
 const failed=await scenario({fail:true});assert.equal(failed.res.code,502);assert.equal(failed.audits.length,0);
 console.log('PASS: authentication, request guard, internal-only targeting, fixed inbox, ZIP failure, email failure, escaping, cooldown and honest acceptance status');
})().catch(e=>{console.error(e);process.exitCode=1;});
