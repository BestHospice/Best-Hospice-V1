'use strict';
// Exercise the real route handlers with synthetic storage. No network or database.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const read = file => fs.readFileSync(require('node:path').join(__dirname, '..', file), 'utf8');
const server = read('server.js');
const html = read('admin-main.html');
const attention = '/api/admin/main/attention';
const territory = '/api/admin/territory/leads';
const routes = {};
let reads = 0;
const createdAt = new Date();
const requests = [
  {id:'unmatched', zip:'30303', contactPhone:'2025550100', createdAt},
  {id:'old',zip:'85004',contactPhone:'2025550128',createdAt:new Date(+createdAt-28*86400000)},
  {id:'test', zip:'96813', contactEmail:'me@me.com', createdAt}
];
const prisma = {
  waitlistRequest: {findMany: async ({take}) => { reads++; return requests.slice(0,take); }},
  lead: {findMany: async () => []},
  notificationJob: {findMany: async () => []}
};
const context = {
  app: {get: (url, handler) => { routes[url] = handler; }}, prisma, console,
  hasAdminAccess: (req, roles) => req.admin && roles.join() === 'main',
  ensureWaitlistTable: async () => {}, ensureLeadAdminStatusColumns: async () => {},
  require: name => { assert.equal(name, './admin-attention'); return require('../admin-attention'); }
};
for (const path of [attention,territory]) {
  const start = server.indexOf("app.get('" + path + "'");
  assert.ok(start >= 0);
  vm.runInNewContext(server.slice(start, server.indexOf('\n});',start)+4), context);
}
async function call(path,query,admin=true) {
  const res = {
    code:200, status(code) { this.code=code;return this; },
    set(k,v) { if (k==='Cache-Control') this.cache=v; },
    json(data) { this.data=data; }
  };
  await routes[path]({query,admin}, res);
  assert.equal(res.code,admin ? 200 : 401);
  if (admin) assert.match(res.cache,/no-store/);
  return JSON.parse(JSON.stringify(res.data));
}
async function run() {
  await call(attention,{summary:'1'},false);
  await call(territory,{view:'list'},false);
  assert.equal(reads,0);
  const summary = await call(attention,{summary:'1'});
  assert.deepEqual(Object.keys(summary).sort(),['checkedAt','counts','limited']);
  assert.deepEqual(summary.counts,{notification:0,routing:0,unmatched:1,followup:0});
  const full = await call(attention,{});
  assert.equal(full.items.length,3);
  assert.equal(full.items.find(i=>i.recordId==='old').ageBand,'historical');
  assert.equal(full.items.filter(x => x.contactState!=='known_test'&&x.ageBand!=='historical').length,summary.counts.unmatched);
  for (const kind of Object.keys(summary.counts)) {
    assert.ok(html.includes('data-queue="'+kind+'"'));
    assert.ok(html.includes('<option value="'+kind+'">'));
  }
  const list = await call(territory,{view:'list'});
  assert.deepEqual(Object.keys(list),['requests']);
  assert.equal(list.requests.length,3);
  assert.equal(list.requests[1].ageBand,'historical');
  const entries = vm.runInNewContext(html.match(/const PANELS = (\[[\s\S]*?\n      \]);/)[1]);
  const groups = vm.runInNewContext(html.match(/const groups = (\[[\s\S]*?\n      \]);\s+const icons/)[1]);
  const labels = Array.from(entries, entry=>entry.label);
  assert.deepEqual(Array.from(groups.flatMap(g=>g[1]), item=>item[0]).sort(),labels.slice().sort());
  let pos=0;
  for(const entry of entries) {
    pos=html.indexOf('<h2>'+entry.start,pos);
    assert.ok(pos>0,'Missing or misplaced section '+entry.label);
  }
  for (const [,target] of html.matchAll(/data-open="([^"]+)"/g)) assert.ok(labels.includes(target),target);
  console.log('PASS: admin access, private counts, test exclusion, list without geocoding, navigation and shortcuts');
}
run().catch(error=>{console.error(error);process.exitCode=1;});
