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
    return window.location.origin + window.location.pathname;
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
    window.gtag('event', 'conversion', {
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

    const script = document.createElement('script');
    script.async = true;
    script.src = `https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(GOOGLE_ADS_ID)}`;
    document.head.appendChild(script);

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
