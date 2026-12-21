const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { careContactError } = require('../care-contact');
const read = file => fs.readFileSync(require('node:path').join(__dirname, '..', file), 'utf8');

for (const file of ['search.html', 'phoenix.html', 'home-care-landing.html']) {
  const html = read(file);
  const phone = html.match(/<input[^>]*name="contactPhone"[^>]*>/)[0];
  const email = html.match(/<input[^>]*name="contactEmail"[^>]*>/)[0];
  assert.match(phone, /type="tel"/);
  assert.match(phone, /\brequired\b/);
  assert.match(email, /type="email"/);
  assert.doesNotMatch(email, /\brequired\b/);
  assert.match(html, /<select[^>]*name="timeline"[^>]*required/);
  assert.match(html, /src="\/care-contact.js(?:\?v=2)?"/);
  assert.doesNotMatch(html, /gtag\(['"]event['"],\s*['"]conversion['"]/);
}
for (const phone of ['(205) 555-0100', '2055550100', '+1 205 555 0100', '+44 20 7946 0999']) {
  for (const email of [undefined, null, '', '   ', 'family@example.test']) {
    assert.equal(careContactError(phone, email), '');
  }
}
for (const phone of [undefined, '', '  ', 123, '1234', '2055550100abc']) {
  assert.match(careContactError(phone, 'family@example.test'), /phone/);
}
for (const email of ['bad', 'test@', {}, '<p>@example.test']) {
  assert.match(careContactError('2055550100', email), /email/);
}

// Execute the actual results handlers with synthetic responses only.
const results = read('search-results.js');
const calls = [];
const button = { style: {}, addEventListener(type, fn) { this.retry = fn; } };
const status = { style: {} };
const ctx = {
  window: { bhAttribution: () => ({ first: { landingPage: "/guides/example" } }) },
  currentZip: '96813', currentTimeline: 'Within a week', currentContactEmail: '',
  currentContactPhone: '2055550100', currentGeoLabel: 'Honolulu',
  extractCityFromLabel: label => label, waitlistSubmitBtn: button, waitlistStatusEl: status,
  fetch: async (url, options) => {
    calls.push({ url, payload: JSON.parse(options.body) });
    return { ok: true, json: async () => ({ ok: calls.length > 1 }) };
  }
};
vm.runInNewContext(results.slice(results.indexOf('function confirmCoverageRequest()'),
  results.indexOf('optionalForm?.addEventListener')), ctx);
(async () => {
  await ctx.saveCoverageRequest();
  assert.match(status.textContent, /could not confirm/);
  assert.equal(button.disabled, false);
  await button.retry();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].url, '/api/waitlist/notify');
  assert.equal(calls[1].payload.contactPhone, ctx.currentContactPhone);
  assert.equal(calls[1].payload.contactEmail, '');
  assert.equal(calls[1].payload.attribution.first.landingPage, '/guides/example');
  assert.equal(button.disabled, true);
  assert.equal(button.style.display, 'none');
  assert.match(status.textContent, /received your request/);
  console.log('PASS: three forms, phone-only validation, optional email, waitlist retry and confirmation');
})().catch(error => { console.error(error); process.exitCode = 1; });
