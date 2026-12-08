'use strict';
const assert = require('node:assert/strict');
const { resolveProviderCmsContext } = require('../cms-provider-resolver');
const { sharedCertification } = require('../cms-shared-certifications');
const members = ['414310a3-2940-4b12-8aa5-db30ae8e383d', '2fd54edc-bd98-486f-9666-37f6974b5f96'];
function client(id, group, mode = 'valid', careType = 'hospice') {
  return {
    provider: { findUnique: async () => ({ id, name: 'Separate listing', careType }) },
    providerExternalIdentity: { findMany: async ({ where }) => {
      if (where.providerId === id && id !== group?.anchorProviderId) {
        return mode === 'conflict' ? [{ externalId: '999999' }] : [];
      }
      if (mode === 'missing') return [];
      const row = { source: 'cms_hospice', identifierType: 'ccn', externalId: group.ccn, verifiedAt: new Date() };
      return mode === 'ambiguous' ? [row, { ...row, externalId: '999999' }] : [row];
    } },
    cmsFacility: { findUnique: async ({ where }) => {
      assert.equal(where.source_ccn.ccn, group.ccn);
      return { id: 'facility', ccn: group.ccn, source: 'cms_hospice', lastSeenReleaseId: 'nov' };
    } },
    cmsFacilityServiceArea: { findMany: async () => [{ zip: '85541' }] },
    cmsRelease: { findFirst: async () => ({ id: 'nov', releaseKey: '2026-11-05' }) }
  };
}
(async () => {
  for (const id of members) {
    const group = sharedCertification(id, 'cms_hospice');
    for (const listing of [id, group.anchorProviderId]) {
      const r = await resolveProviderCmsContext(client(listing, group), listing);
      assert.equal(r.status, 'resolved');
      assert.equal(r.provider.id, listing);
      assert.equal(r.facility.ccn, group.ccn);
      assert.equal(r.metricScope.type, 'shared_certification');
      assert.ok(r.metricScope.notice.includes('not this listing independently'));
      assert.ok(!JSON.stringify(r.metricScope).includes(group.anchorProviderId));
    }
    for (const mode of ['missing', 'ambiguous', 'conflict']) {
      const r = await resolveProviderCmsContext(client(id, group, mode), id);
      assert.notEqual(r.status, 'resolved');
      assert.equal(r.facility, null);
    }
    assert.equal((await resolveProviderCmsContext(client(id, group, 'valid', 'home-care'), id)).status, 'unsupported_care_type');
  }
  for (const id of ['55dc7d9d-b13a-4ac6-bcaa-a70ace49d75a', '8e843524-2848-4738-ab4f-d705b36caa48', 'unreviewed']) {
    assert.equal(sharedCertification(id, 'cms_hospice'), null);
    assert.equal((await resolveProviderCmsContext(client(id, null), id)).status, 'no_verified_identity');
  }
  console.log('PASS: shared scope for both listings; missing, ambiguous, conflicting, unsupported and unreviewed identities fail closed.');
})().catch(e => { console.error(e); process.exitCode = 1; });
