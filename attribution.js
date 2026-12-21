/**
 * First-party attribution for consented visits. Keep discovery across visits,
 * but keep the latest arrival in this tab so a later direct visit does not
 * inherit an old ad. Never retain a care form query string or URL fragment.
 */
(function () {
  const FIRST = 'bh_attr_first';
  const LAST = 'bh_attr_visit';
  const OWN_HOST = /(^|\.)besthospice\.com$/i;
  const SESSION_MS = 30 * 60 * 1000;
  let current = null;

  function allowed() {
    try {
      return window.localStorage.getItem('bhhh_cookie_consent_v1') === 'granted' &&
        window.localStorage.getItem('bhhh_analytics_exclude_v1') !== '1';
    } catch (_) { return false; }
  }

  function origin(url) {
    try {
      const parsed = new URL(url);
      if (/^https?:$/.test(parsed.protocol) && !OWN_HOST.test(parsed.hostname)) return parsed.origin;
    } catch (_) {}
    return null;
  }

  // Restrict older stored touches to these fields before using them again.
  function clean(touch) {
    if (!touch || typeof touch.landingPage !== 'string') return null;
    const page = touch.landingPage.split(/[?#]/, 1)[0];
    if (!/^\/(?!\/)[a-z0-9._/-]{0,240}$/i.test(page)) return null;
    const result = { landingPage: page, referrer: origin(touch.referrer), at: touch.at };
    for (const key of ['source', 'medium', 'campaign', 'term', 'content', 'gclid', 'fbclid']) {
      result[key] = typeof touch[key] === 'string' ? touch[key].trim().slice(0, 255) || null : null;
    }
    return result;
  }

  function capture() {
    current = null;
    if (!allowed()) return;
    try {
      const params = new URLSearchParams(window.location.search);
      const referrer = origin(document.referrer);
      const braid = params.get('gbraid') || params.get('wbraid');
      const arrival = clean({
        source: braid ? 'google' : params.get('utm_source'),
        medium: braid ? 'cpc' : params.get('utm_medium'),
        campaign: params.get('utm_campaign'), term: params.get('utm_term'),
        content: params.get('utm_content'), gclid: params.get('gclid'),
        fbclid: params.get('fbclid'), referrer,
        landingPage: window.location.pathname, at: new Date().toISOString()
      });
      if (!arrival) return;
      let first, visit;
      try { first = clean(JSON.parse(window.localStorage.getItem(FIRST))); } catch (_) {}
      try { visit = JSON.parse(window.sessionStorage.getItem(LAST)); } catch (_) {}
      const previous = clean(visit?.touch);
      const external = arrival.source || arrival.medium || arrival.gclid || arrival.fbclid || referrer;
      // A first consent on an internal page cannot reconstruct the arrival.
      if (!external && document.referrer && !previous) return;
      const continuing = previous && (document.referrer || Date.now() - visit.seen < SESSION_MS);
      const last = !external && continuing ? previous : arrival;
      first = first || last;
      window.localStorage.setItem(FIRST, JSON.stringify(first));
      window.localStorage.removeItem('bh_attr_last');
      window.sessionStorage.setItem(LAST, JSON.stringify({ touch: last, seen: Date.now() }));
      current = { first, last, gclid: last.gclid || first.gclid, fbclid: last.fbclid || first.fbclid };
    } catch (_) { /* An unavailable browser store must never prevent submission. */ }
  }

  window.bhAttribution = () => allowed() ? current : null;
  window.addEventListener('bhhh:consent', capture);
  capture();
})();
