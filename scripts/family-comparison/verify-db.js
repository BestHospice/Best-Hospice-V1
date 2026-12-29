// Use only against a disposable database loaded with the same release as verify.py.
'use strict';
const fs = require('node:fs');
const assert = require('node:assert/strict');
const { PrismaClient } = require('@prisma/client');
const { lookup } = require('../../family-hospice-search');
const url = new URL(process.env.DATABASE_URL);
assert.equal(url.hostname, 'localhost');
assert.ok(url.searchParams.get('host')?.startsWith('/private/tmp/bh-compare-'));
const prisma = new PrismaClient();
async function verify() {
  const data = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const zips = Object.keys(data.areas);
  const start = Date.now();
  let count = 0;
  for (let i = 0; i < zips.length; i += 3) {
    await Promise.all(zips.slice(i, i + 3).map(async zip => {
      const result = await lookup(prisma, zip);
      const expected = data.areas[zip].map(ccn => data.offices[ccn]);
      const byCcn = (a,b) => a.ccn.localeCompare(b.ccn);
      assert.equal(result.release, data.release);
      assert.deepEqual(result.offices.sort(byCcn), expected.sort(byCcn), zip);
      for (const key of ['stars','recommend']) {
        assert.deepEqual(result.periods[key], expected.some(row => row[key] !== null) ? data.periods[key] : null);
      }
      count += expected.length;
    }));
  }
  assert.equal((await lookup(prisma,'99999')).offices.length, 0);
  console.log('PASS', zips.length, 'service ZIPs,',count,'listings, scores and periods in',Date.now()-start,'ms');
}
// Emulate a newer roster with no scores and a removed service area, then roll back.
async function verifyRefresh() {
  const rollback = new Error('rollback local fixtures');
  const source = 'cms_hospice';
  const first = await prisma.cmsFacilityMeasure.findFirstOrThrow({
    where: {source, measureCode:'RECOMMEND_TBV', suppressed:false, facility:{serviceAreas:{some:{}}}},
    select:{facilityId:true,facility:{select:{ccn:true,serviceAreas:{select:{id:true,zip:true},take:1}}}}
  });
  const area = first.facility.serviceAreas[0];
  await assert.rejects(prisma.$transaction(async tx => {
    const rel = await tx.cmsRelease.create({data:{source,releaseKey:'2099-01-01',capturedAt:new Date(),datasetCount:6}});
    await tx.cmsFacility.update({where:{id:first.facilityId},data:{lastSeenReleaseId:rel.id}});
    await tx.cmsFacilityServiceArea.update({where:{id:area.id},data:{lastSeenReleaseId:rel.id}});
    const next = await lookup(tx,area.zip);
    assert.equal(next.release,rel.releaseKey);
    assert.equal(next.offices.length,1);
    assert.equal(next.offices[0].ccn,first.facility.ccn);
    assert.equal(next.awaitingScores,true);
    assert.equal(next.offices[0].recommend,null);
    assert.equal(next.offices[0].stars,null);
    await tx.cmsFacilityMeasure.create({data:{facilityId:first.facilityId,source,measureCode:'RECOMMEND_TBV',
      releaseId:rel.id,valueNumeric:77,valueRaw:'77',suppressed:false,footnoteCodes:[],
      periodStart:new Date('2097-01-01'),periodEnd:new Date('2098-12-31')}});
    const scored = await lookup(tx,area.zip);
    assert.equal(scored.awaitingScores,false);
    assert.equal(scored.offices[0].recommend,77);
    assert.equal(scored.offices[0].stars,null);
    throw rollback;
  }),e=>e===rollback);
  console.log('PASS new roster, retired ZIP associations, partial score refresh and rollback');
}
verify().then(verifyRefresh).finally(() => prisma.$disconnect());
