// Run without a database, API keys, dependencies or network access.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const read = name => fs.readFileSync(require('node:path').join(__dirname, '..', name), 'utf8');
const server = read('server.js');
const rate = Number(server.match(/const PROVIDER_MONTHLY_RATE = (\d+);/)[1]);
const pages = {};
for (const name of ['index','why','who-we-serve','faq-blog','provider-tools','provider','provider-billing','search','discharge-planners']) {
  const html = read(name + '.html');
  const copy = html.replace(/<script[^>]*>[\s\S]*?<\/script>/gi,'')
    .replace(/<style[^>]*>[\s\S]*?<\/style>/gi,'').replace(/<\/?a\b[^>]*>/gi,'').replace(/<[^>]+>/g, ' ').replace(/\s+/g,' ');
  pages[name] = copy;
  for (const [,schema] of html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) {
    const items = [JSON.parse(schema)].flat();
    for (const item of items.filter(x => x['@type'] === 'FAQPage')) {
      for (const {acceptedAnswer:{text}} of item.mainEntity) {
        if (/^Yes\. Families can explore|^Enter the ZIP code where|^Participating providers can|^Coverage varies by ZIP|^We check for matches/.test(text)) {
          assert.ok(copy.includes(text), name + ' has a different public answer and search snippet');
        }
      }
    }
  }
  const publicText = copy + ' ' + [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>|<meta [^>]+>/g)].map(m=>m[0]).join(' ');
  assert.doesNotMatch(publicText, /higher tiers|Enterprise pricing|earlier notifications|24.hour response guarantee|within 24 hours|across \d+ states|within (?:about )?60 miles|subscribe to receive referrals|providers pay to be listed|plan tier/i, name);
}
for (const name of ['faq-blog','provider','provider-billing']) {
  const rates = [...pages[name].matchAll(/\$(\d+) per month,? per location/gi)].map(m => Number(m[1]));
  assert.ok(rates.length && rates.every(v => v === rate), name + ' must match the standard Partner price per location');
}
for (const name of ['index','why','who-we-serve','faq-blog']) {
  assert.match(pages[name], /families/i, name);
  assert.match(pages[name], /Medicare|CMS/, name);
  assert.match(pages[name], /monthly (?:executive )?report/i, name);
}
for (const name of ['why','who-we-serve','faq-blog','provider-tools']) {
  assert.match(pages[name], /linked locations|linked offices/i, name);
  assert.match(pages[name], /verified (?:Medicare )?certification match/i, name);
}
assert.match(read('provider-overview.html'), /Executive overview/);
assert.match(read('provider-dashboard-home.html'), /href="provider-report.html"/);
const abel = server.slice(server.indexOf('const clientSystemPrompt'), server.indexOf('// ---------- PROVIDER AUTHED ----------'));
assert.match(abel,/Partner membership is \$\$\{PROVIDER_MONTHLY_RATE\} per month per location/);
assert.doesNotMatch(abel, /Enterprise tiers|60 miles|providers pay to be listed|Start Questionnaire”/i);
console.log('PASS public offering, structured answers, membership rates, provider tools and Abel');
