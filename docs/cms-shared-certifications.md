# Shared CMS certification associations

Reviewed and authorized December 8, 2026. `cms-shared-certifications.js` contains two explicit, source-backed CMS-only associations:

* Arizona Care Payson to Arizona Care Phoenix, CCN 031645. CMS September 29, 2026 enrollment O20150914001521 and additional-address records explicitly include 1100 N Beeline Highway Suite D, Payson.
* VitalCaring Tucson to the existing Traditions Tucson certification, CCN 031659. CMS enrollment maps NPI 1144762394 to that CCN; the official NPI record updated October 13, 2026 lists both Traditions Health and VitalCaring Group as DBAs at 4732 N Oracle Road Suite 115.

This preserves the exclusive external identity row and resolves each reviewed member through its exact verified anchor. No schema migration, identity reassignment, account merge, referral sharing, billing change, or login permission change occurs. Missing/ambiguous anchor identities and conflicting direct identities fail closed. Associations are not transitive, inferred, or accepted from API input.

Both the anchor and member receive `metricScope` metadata. All market-derived responses retain it in `facility.metricScope`; the intelligence page displays a persistent scope notice when any CMS response supplies it, including lazy tabs and empty datasets. CMS quality, coverage and competitors are certification-level data, not independently measured office metrics. Referral analytics stay on their existing authenticated provider scope.

Otium 001521 is not connected: CMS Q3 2026 certification data marks it terminated effective April 23, 2026. Choice Union Hills is not connected: historical 031716 evidence does not prove a current additional-location relationship. Do not add either without new verified evidence.

Future associations require explicit public-record evidence, review, and deployment of the registry. If a certification moves or a listing's legal identity changes, review or remove its association. Do not turn this into a fuzzy matching fallback.

Validation: `node scripts/test-cms-shared-certifications.js`, existing resolver, My Market UI, quality, competitor and roster suites. Existing database suites additionally require an isolated `TEST_DATABASE_URL`.
