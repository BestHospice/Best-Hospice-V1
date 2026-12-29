# Nationwide family comparisons

The homepage and hamburger menu both link to /compare-hospices.html. The separate city prototype uses office geography. The nationwide tool uses CMS service ZIPs, so counts are expected to differ. The ZIP tool is one canonical page. Its POST search returns public data only and creates no listing, lead or contact.

## Refresh and verify

The website reads the most recent imported hospice roster. Both facility and service area must belong to that release. Only RECOMMEND_TBV and SUMMARY_STAR_RATING values from that same release may be displayed. The normal CMS roster import makes new locations visible. If the quality import lags, the directory labels missing survey data and does not borrow older scores. Archives alone do not update the website. Follow the existing CMS release procedures. No CMS write access is needed at request time.

The private review HTML is a frozen copy. Build it in a directory outside the website and regenerate it when reviewing a later release.

```sh
python3 -B scripts/family-comparison/verify.py reports/cms-archive/hospice/2026-11-05 /tmp/compare-public.json
python3 scripts/family-comparison/preview.py /tmp/compare-public.json /tmp/compare.html
node --test scripts/test-family-comparison.js
node scripts/test-city-care-landing.js
```

For a full comparison, use a disposable local PostgreSQL database loaded with the same CMS release. Set DATABASE_URL to its localhost URL using a private socket directory under /private/tmp/bh-compare-*. Run `node scripts/family-comparison/verify-db.js /tmp/compare-public.json`. This runs every service ZIP through the production lookup, verifies the two periods separately, simulates a new release in a rolled-back transaction and verifies old associations disappear. Use only an isolated test database.

For the November 2026 snapshot, verify 85712 (Tucson), 02108 (leading zero), 90044 (long list), 85244 (partial comparison), 36439 (no shared score), 36057 (one office) and 99999 (empty results). Check search, selection, network failure, keyboard access, swipe, and contact form handoff. A comparison must not submit the care form, set consent or direct the request to the selected offices.

## Earlier city prototype

Build a local review file outside the public website. No live mailbox, database, provider session or network connection is needed.

```sh
python3 scripts/family-comparison/build.py reports/cms-archive/hospice/2026-11-05 Tucson AZ /tmp/tucson.html
node scripts/test-public-offering.js
node scripts/test-provider-billing-copy.js
```

Use a complete, reviewed CMS archive. The output includes every office in the named city and state in the general file, sorted alphabetically. Each survey row must agree on certification, facility name, city and state. A city office is not proof of coverage or a Best Hospice partnership. No matching to internal provider accounts takes place. The two survey measures have separate reporting windows. Confirm them on every refresh. Only office names, office ZIP codes and the two public survey measures are shown.

This is a standalone preview. After review, integrate the comparison into the existing city page at the Medicare section, preserve the callback form, consent, source tracking and canonical URL, and avoid a duplicate indexed page. Keep the existing regional cohort distinct from this city-office list. Use only the local guide where the office set or survey results cannot support a comparison. Check local context, illustration, request destination and coverage wording before adding a city. Keep provider comparisons against peers, action plans and executive reports in the portal.

## When an offering changes

Review family search and consent against the actual form and routing. Check the homepage cards, Who We Are, Who We Serve, FAQs, Provider Tools, membership and billing, the discharge planner page, Abel, and the corresponding search snippets. Verify pricing per location and the distinction between a public record, a participating provider and an eligible CMS comparison. Confirm new features in the actual portal before mentioning them. Update the accuracy checks when the underlying offering changes. These checks detect known contradictions and omissions, but cannot infer a new product's purpose or promise.
