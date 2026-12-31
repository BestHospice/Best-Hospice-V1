const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { careContactError } = require('../care-contact');
const read = file => fs.readFileSync(require('node:path').join(__dirname, '..', file), 'utf8');

for (const file of ['search.html', 'phoenix.html', 'home-care-landing.html']) {
  const html = read(file);
  assert.match(html, /action="search-results.html" method="post"/);
  assert.match(html, /<button type="submit" disabled/);
  assert.match(html, /More than one provider/);
  assert.match(html, /name="zip"[^>]*aria-describedby="zip-status"/);
  assert.equal((html.match(/id="zip-status" role="status"/g)||[]).length,1);
  assert.ok(html.includes('/care-options.js?v=3') && html.includes('/styles/care-options.css?v=3'));
  const phone = html.match(/<input[^>]*name="contactPhone"[^>]*>/)[0];
  const email = html.match(/<input[^>]*name="contactEmail"[^>]*>/)[0];
  assert.match(phone, /type="tel"/);
  assert.match(phone, /\brequired\b/);
  assert.match(email, /type="email"/);
  assert.doesNotMatch(email, /\brequired\b/);
  assert.match(html, /<select[^>]*name="timeline"[^>]*required/);
  assert.match(html, /src="\/care-contact.js\?v=5"/);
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
  currentScope:undefined, ...require('../care-contact'), currentZip: '96813', currentTimeline: 'Within a week', currentContactEmail: '',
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
  assert.match(status.textContent, /Best Hospice received your request/);
  const card = read('search-results.html').split('id="no-providers-card"')[1].split('</section>')[0];
  assert.doesNotMatch(card, /no (participating|matching|providers)|couldn.t match|contacted a provider/i);
  console.log('PASS: three forms, phone-only validation, optional email, waitlist retry and confirmation');
})().catch(error => { console.error(error); process.exitCode = 1; });

// Exercise the real browser validation and handoff without loading a results page.
for (const city of [false, true]) {
  let destination, submit;
  const button = {disabled: true};
  const fields = {zip:'85001', timeline:'Within a month', contactPhone:'123', contactEmail:'', consent:'on'};
  const form = {
    hasAttribute: key => key === 'data-city-request' && city,
    getAttribute: () => city ? '/search-results.html' : 'search-results.html',
    querySelector: () => button,
    addEventListener: (event, fn) => { if (event === 'submit') submit = fn; },
    reportValidity: () => !phone.error && !email.error && !!fields.consent
  };
  const field = () => ({form, addEventListener() {}, setCustomValidity(v) { this.error = v; }});
  const phone = field(), email = field();
  phone.value = fields.contactPhone;
  email.value = fields.contactEmail;
  vm.runInNewContext(read('care-contact.js'), {
    window:{location:{assign: url => {destination = url;}}},
    document:{querySelector: selector => selector.includes('contactPhone') ? phone : email},
    FormData: class { constructor(source) { assert.equal(source, form); return Object.entries(fields); } },
    URLSearchParams
  });
  assert.equal(button.disabled, false);
  const event = {preventDefault(){this.prevented = true;}, stopImmediatePropagation(){}};
  submit(event);
  assert.equal(destination, undefined);
  phone.value = fields.contactPhone = '(602) 555-0100';
  fields.consent = '';
  submit(event);
  assert.equal(destination, undefined);
  fields.consent = 'on';
  submit(event);
  assert.ok(event.prevented);
  const result = new URL(destination, 'https://example.test/hospice-care/phoenix-az');
  assert.equal(result.pathname, '/search-results.html');
  assert.equal(result.search, '');
  assert.deepEqual(Object.fromEntries(new URLSearchParams(result.hash.slice('#request='.length))), fields);
}
console.log('PASS: city and standalone phone-only handoff, required consent and no contact query string');
