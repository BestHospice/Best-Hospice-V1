
'use strict';
// Reviewed public-record associations, authorized December 8, 2026.
// These are CMS-only relationships, never account access or referral routing.
// A connection is usable only while the exact anchor identity remains verified.
const groups = Object.freeze([
  {
    source: 'cms_hospice', ccn: '031645',
    anchorProviderId: '2968bb94-4a67-4fe4-8dc9-1314fbcb497d',
    memberProviderId: '414310a3-2940-4b12-8aa5-db30ae8e383d',
    relationship: 'additional_location', verifiedAt: '2026-12-08',
    evidence: ['https://data.cms.gov/sites/default/files/2026-10/Hospice_Additional_Addresses_2026.09.29.csv',
      'https://data.cms.gov/sites/default/files/2026-10/e9ba26c4-dca7-4c06-8ab8-06521b46bd4f/Hospice_Enrollments_2026.09.29.csv']
  },
  {
    source: 'cms_hospice', ccn: '031659',
    anchorProviderId: 'e2e6ccb4-46e8-4032-a704-4ef607ee4cfb',
    memberProviderId: '2fd54edc-bd98-486f-9666-37f6974b5f96',
    relationship: 'shared_legal_entity', verifiedAt: '2026-12-08',
    evidence: ['https://npiregistry.cms.hhs.gov/provider-view/1144762394',
      'https://data.cms.gov/sites/default/files/2026-10/e9ba26c4-dca7-4c06-8ab8-06521b46bd4f/Hospice_Enrollments_2026.09.29.csv']
  }
]);
function sharedCertification(providerId, source) {
  return groups.find(g => g.source === source &&
    (g.memberProviderId === providerId || g.anchorProviderId === providerId)) || null;
}
function publicScope(group) {
  return {
    type: 'shared_certification', ccn: group.ccn,
    relationship: group.relationship, verifiedAt: group.verifiedAt,
    notice: `Shared CMS certification ${group.ccn}. CMS quality scores, service ZIP codes and competitor comparisons describe the certification as a whole, not this listing independently. Your referrals and site activity remain specific to your provider account.`
  };
}
module.exports = { sharedCertification, publicScope };
