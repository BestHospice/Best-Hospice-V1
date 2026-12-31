'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const server = fs.readFileSync('server.js','utf8');
const page = fs.readFileSync('provider-dashboard.html','utf8');
const pick = (source, start, end) => source.slice(source.indexOf(start), source.indexOf(end, source.indexOf(start)));
const publicRows = [
  { id:'1', name:'Sample Hospice Phoenix Area', city:'Fountain Hills', state:'AZ', zip:'85268' },
  { id:'2', name:'Sample Hospice Prescott Area', city:'Prescott Valley', state:'AZ', zip:'86314' },
  { id:'3', name:'Another Hospice', city:'Phoenix', state:'AZ', zip:'85016' },
  { id:'4', name:'Another Hospice', city:'Phoenix', state:'AZ', zip:'85027' },
  { id:'5', name:'Test Hospice', city:'Phoenix', state:'Oregon', zip:'97535' }
];
const all = [...publicRows, { id:'6', name:'Reference', city:'Private', state:'AZ', zip:'99999', internalRole:'cms_reference' }];
const prisma = { provider: { findMany: async ({where, select}) => {
  const rows = where?.internalRole === null ? publicRows : all;
  return rows.map(r=>Object.fromEntries(Object.keys(select).map(k=>[k,r[k]])));
}}};
let handler;
const setup = pick(server,'const stateNameMap =','// Canonical location URL') +
  pick(server,'function normalizeStateLabel(', 'function stateCandidatesFromSlug') +
  pick(server,'async function publicOfficeLocations()', '// Public provider data for search results page');
new Function('prisma','app','PUBLIC_PROVIDER_WHERE',setup)(prisma, { get:(_,fn)=>{handler=fn;} }, { internalRole:null });
async function data(query) {
  let result;
  await handler({query}, {json:v=>{result=v;}});
  return result;
}
(async()=>{
  const plain=await data({});
  const detailed=await data({locations:'1'});
  assert.deepEqual(plain,{providers:all.map(({id,name})=>({id,name}))});
  assert.deepEqual(plain.providers,detailed.providers);
  assert.equal(detailed.locations.length,publicRows.length);
  for(const p of detailed.locations) assert.deepEqual(Object.keys(p).sort(),['city','id','state','stateName','zip']);
  const script = pick(page,'const fold =','async function loadProviders()')+
    pick(page,'function renderProviderOptions()', 'function getSelectedProviderId()');
  const probe=new Function('data',`
    const search={},stateFilter={},cityFilter={},officeResults={replaceChildren(){}};
    const el=()=>({}), appendOffices=()=>{}, setStatus=()=>{};
    ${script}
    const providers=officeIndex(data);
    return (q='',state='',city='')=>{
      search.value=q; stateFilter.value=state; cityFilter.value=fold(city);
      renderProviderOptions();return matches.map(p=>p.id);
    };`);
  const find=probe(detailed);
  assert.deepEqual(find(),[]);
  assert.deepEqual(find('sample PHOENIX'),['1']);
  assert.deepEqual(find('','AZ','Phoenix'),['1','3','4']);
  assert.deepEqual(find('','AZ','Fountain Hills'),['1']);
  assert.deepEqual(find('','AZ','Prescott'),['2']);
  assert.deepEqual(find('','OR','Phoenix'),['5']);
  assert.deepEqual(find('another 85016'),['3']);
  assert.deepEqual(find('85027'),['4']);
  assert.deepEqual(find('unlisted'),[]);
  assert.deepEqual(find('Reference'),['6']);
  assert.deepEqual(find('Private'),[]);
  assert.deepEqual(probe(plain)('sample'),['1','2']);
  console.log('PASS office search, state/city filters, named areas, duplicate ZIP disambiguation, internal privacy and legacy feed');
})().catch(e=>{console.error(e);process.exitCode=1;});
