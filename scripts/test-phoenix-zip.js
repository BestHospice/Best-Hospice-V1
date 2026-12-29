const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const src = fs.readFileSync('server.js','utf8');
const start = src.indexOf("app.post('/api/search/coverage-preview'");
assert.ok(start > 0);
const provider = {id:'a',name:'A',careType:'hospice',lat:33.46,lon:-112.07,
  internalRole:null,receiveClientLeads:true,email:'a@example.invalid',planStatus:'unpaid'};
const rows = [provider, {...provider,id:'duplicate'},
  {...provider,id:'b',name:'B',careType:'home-care',serviceZipCodes:'85004'},
  {...provider,id:'c',name:'C',serviceZipCodes:'85001'},
  {...provider,id:'d',name:'D',receiveClientLeads:false},
  {...provider,id:'e',name:'E',internalRole:'admin'},
  {...provider,id:'f',name:'F',lat:40},
  {...provider,id:'g',name:'G',email:''}];
let route;
vm.runInNewContext(src.slice(start,src.indexOf('\n});',start)+4),{
  app:{post:(_,handler)=>{route=handler;}},PUBLIC_PROVIDER_WHERE:{internalRole:null},
  ...require('../consumer-lead-eligibility'), ...require('../care-contact'),
  resolveConsumerLocation:async zip=>({zip,lat:zip==='00000'?null:zip==='85004'?33.45:30,lon:-112.07}),
  prisma:{provider:{findMany:async({where})=>{
    assert.deepEqual({...where},{internalRole:null,receiveClientLeads:true});
    return rows.filter(row=>Object.entries(where).every(([k,v])=>row[k]===v));
  }}}
});
async function preview(zip,locations=false){
  let code=200;
  return route({body:{zip,locations}},{set:(k,v)=>assert.deepEqual([k,v],['Cache-Control','no-store']),
    status(n){code=n;return this;},json:body=>[code,{...body}]});
}
(async()=>{
  for(const bad of [85004,'8500','85004x',null])assert.equal((await preview(bad))[0],400);
  assert.equal((await preview('00000'))[0],503);
  assert.deepEqual(await preview('85004'),[200,{total:2,hospice:1}]);
  assert.deepEqual(await preview('12345'),[200,{total:0,hospice:0}]);
  assert.deepEqual(JSON.parse(JSON.stringify(await preview('85004', true))),[200,{total:2,hospice:1,locations:[
    {id:'a',name:'A',careType:'hospice'},{id:'b',name:'B',careType:'home-care'}
  ]}]);
  console.log('PASS: count-only coverage, active unpaid locations, exclusions, duplicates, no match and lookup failure');
})().catch(e=>{console.error(e);process.exitCode=1;});
