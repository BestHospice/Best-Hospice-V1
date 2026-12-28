(() => {
  const GOOGLE_ADS_ID = 'AW-17909571702';
  const META_PIXEL_ID = '1447731666875537';
  let loaded = false;
  const sentRequests = new Set();
  function hasConsent() {
    try { return localStorage.getItem('bhhh_cookie_consent_v1') === 'granted'; }
    catch (_) { return window.bhhhConsentGranted === true; }
  }
  function safePageLocation() {
    const page = window.location.origin + window.location.pathname;
    // Preserve Google auto-tagging on the landing page only. Never copy the
    // whole query string, care form answers, or an old click from storage.
    if (window.location.pathname === '/search-results.html' || !window.location.search) return page;
    const params = new URLSearchParams(window.location.search);
    const ids = new URLSearchParams();
    for (const key of ['gclid', 'wbraid', 'gbraid']) {
      const value = params.get(key);
      if (value && /^[a-zA-Z0-9_-]{1,255}$/.test(value)) ids.set(key, value);
    }
    return ids.toString() ? page + '?' + ids : page;
  }

  function diagnostic(name) {
    try { if (hasConsent()) window.trackBhhhEvent?.(name); } catch (_) {}
  }

  // Count only a server-accepted initial request with at least one queued provider.
  // Do not send contact details, ZIP, care answers or our internal lead ID.
  window.trackBhhhAcceptedRequest = function (result) {
    if (!hasConsent() || !result || result.ok !== true || result.mode !== 'initial' ||
        result.waitlisted || result.deduplicated || !result.leadId ||
        !(Number(result.notified) > 0)) return false;
    const key = 'bhhh_ads_request_' + result.leadId;
    if (sentRequests.has(key)) return false;
    try { if (sessionStorage.getItem(key)) return false; } catch (_) {}
    if (!window.crypto?.randomUUID) return false;
    const transactionId = window.crypto.randomUUID();
    loadGoogleAdsTag();
    diagnostic('ads_tag_queued');
    window.gtag('event', 'conversion', {
      // This callback only confirms local tag processing, never attribution.
      event_callback: () => diagnostic('ads_tag_callback'),
      send_to: 'AW-17909571702/k0CaCO6QvscdEPbA-dtC',
      transaction_id: transactionId,
      page_location: safePageLocation(),
      page_referrer: '',
      allow_ad_personalization_signals: false
    });
    sentRequests.add(key);
    try { sessionStorage.setItem(key, 'sent'); } catch (_) {}
    return true;
  };

  function loadGoogleAdsTag() {
    if (window.__bhhhGtagLoaded) return;
    window.__bhhhGtagLoaded = true;
    window.dataLayer = window.dataLayer || [];
    window.gtag = window.gtag || function(){ window.dataLayer.push(arguments); };

    // Retry a failed script load once. Keep the original queue, configuration
    // and transaction ID so a delayed load cannot enqueue a second conversion.
    function fetchTag(retry) {
      if (!hasConsent()) return;
      const script = document.createElement('script');
      script.async = true;
      script.src = `https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(GOOGLE_ADS_ID)}`;
      script.onerror = () => {
        script.onerror = null;
        if (retry) diagnostic('ads_tag_error');
        else if (hasConsent()) window.setTimeout(() => fetchTag(true), 1500);
      };
      document.head.appendChild(script);
    }
    fetchTag(false);

    window.gtag('js', new Date());
    window.gtag('config', GOOGLE_ADS_ID, {
      page_location: safePageLocation(),
      page_referrer: '',
      allow_ad_personalization_signals: false,
      allow_google_signals: false,
      allow_enhanced_conversions: false
    });
  }

  function loadMetaPixel() {
    if (window.fbq) return;
    (function(f,b,e,v,n,t,s){
      if(f.fbq) return;
      n=f.fbq=function(){n.callMethod ? n.callMethod.apply(n,arguments) : n.queue.push(arguments)};
      if(!f._fbq) f._fbq=n;
      n.push=n;
      n.loaded=true;
      n.version='2.0';
      n.queue=[];
      t=b.createElement(e);
      t.async=true;
      t.src=v;
      s=b.getElementsByTagName(e)[0];
      s.parentNode.insertBefore(t,s);
    })(window, document, 'script', 'https://connect.facebook.net/en_US/fbevents.js');

    window.fbq('init', META_PIXEL_ID);
    window.fbq('track', 'PageView');
  }

  function loadMarketingTags() {
    if (loaded) return;
    loaded = true;
    loadGoogleAdsTag();
    // Results URLs contain contact fields. Never load Meta on that page.
    if (window.location.pathname !== '/search-results.html') loadMetaPixel();
  }

  if (hasConsent()) {
    loadMarketingTags();
  }

  window.addEventListener('bhhh:consent', (e) => {
    if (e?.detail?.state === 'granted') {
      loadMarketingTags();
    }
  });
})();
