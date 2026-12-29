"""Build the ZIP preview outside the website from verify.py's public-only output."""
import json
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
data = json.loads(Path(sys.argv[1]).read_text())
page = (root / 'compare-hospices.html').read_text()
js = (root / 'family-comparison.js').read_text()
css = (root / 'styles/family-comparison.css').read_text()
# Use the same UI with an offline data source. No third-party scripts or form submissions.
start = js.index('  async function loadZip')
end = js.index('  function announce', start)
js = js[:start] + """
  const fixture = JSON.parse(document.getElementById('publicData').textContent);
  async function loadZip(zip) {
    const offices = (fixture.areas[zip] || []).map(c => fixture.offices[c]);
    const periods = {};
    for (const key of ['recommend', 'stars']) {
      periods[key] = offices.some(o => o[key] != null) ? fixture.periods[key] : null;
    }
    return { release: fixture.release, periods, offices };
  }
""" + js[end:]
js = js.replace("'/search.html#", "'https://www.besthospice.com/search.html#")
page = page.replace('href="/', 'href="https://www.besthospice.com/')
page = page.replace('<link rel="stylesheet" href="https://www.besthospice.com/styles/family-comparison.css">', '<style>'+css+'</style>')
page = page.replace('<script src="/family-comparison.js" defer></script>', """<meta name="robots" content="noindex">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">""")
page = page.replace('For families &nbsp; · &nbsp; Medicare data','Private preview &nbsp; · &nbsp; Medicare data')
page = page.replace('Ready to request a call?', 'The Find care link opens the live website.')
payload = json.dumps(data, separators=(',', ':')).replace('<',r'\u003c')
page = page.replace('</body>', '<script id="publicData" type="application/json">'+payload+'</script><script>'+js+'</script></body>')
assert 'fetch(' not in page and '<script src=' not in page
Path(sys.argv[2]).write_text(page)
