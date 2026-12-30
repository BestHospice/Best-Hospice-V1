(() => {
  const ADMIN_PATH_RE = /^\/admin/i;
  if (ADMIN_PATH_RE.test(location.pathname)) return;

  const EVENT_URL = '/api/analytics/event';
  const VIEWER_KEY = 'bhhh_viewer_id_v1';
  const SESSION_KEY = 'bhhh_session_id_v1';
  const EXCLUDE_KEY = 'bhhh_analytics_exclude_v1';
  const SCROLL_STEPS = [25, 50, 75, 100];

  let started = false;
  let maxScroll = 0;
  let lastScrollSent = 0;
  const pageStart = Date.now();

  function uid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return `${Date.now()}-${Math.random().toString(36).slice(2, 11)}`;
  }

  function getViewerId() {
    let id = localStorage.getItem(VIEWER_KEY);
    if (!id) {
      id = uid();
      localStorage.setItem(VIEWER_KEY, id);
    }
    return id;
  }

  function getSessionId() {
    if (!started) return '';
    let id = sessionStorage.getItem(SESSION_KEY);
    if (!id) {
      id = uid();
      sessionStorage.setItem(SESSION_KEY, id);
    }
    return id;
  }

  window.getBhhhSessionId = getSessionId;

  function isAnalyticsExcluded() {
    try {
      return localStorage.getItem(EXCLUDE_KEY) === '1';
    } catch (_) {
      return false;
    }
  }

  function setAnalyticsExcluded(enabled) {
    try {
      localStorage.setItem(EXCLUDE_KEY, enabled ? '1' : '0');
    } catch (_) {}
  }

  try {
    const qs = new URLSearchParams(window.location.search || '');
    if (qs.get('noanalytics') === '1') setAnalyticsExcluded(true);
    if (qs.get('noanalytics') === '0') setAnalyticsExcluded(false);
  } catch (_) {}

  window.bhhhSetAnalyticsExclusion = (enabled) => {
    setAnalyticsExcluded(Boolean(enabled));
  };

  // A missing storage permission, blocked script or beacon must never stop care.
  function postEvent(payload, useBeacon = false) {
    if (!started || window.bhhhConsentGranted === false) return;
    try { sendEvent(payload, useBeacon); } catch (_) {}
  }

  function sendEvent(payload, useBeacon) {
    if (isAnalyticsExcluded()) return;
    const body = JSON.stringify({
      viewerId: getViewerId(),
      sessionId: getSessionId(),
      path: location.pathname,
      referrer: document.referrer ? new URL(document.referrer).origin : '',
      ...payload
    });

    if (useBeacon && navigator.sendBeacon) {
      const blob = new Blob([body], { type: 'application/json' });
      if (navigator.sendBeacon(EVENT_URL, blob)) return;
    }

    fetch(EVENT_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
      keepalive: true
    }).catch(() => {});
  }

  function computeScrollDepth() {
    const doc = document.documentElement;
    const scrollTop = window.scrollY || doc.scrollTop || 0;
    const maxHeight = Math.max(1, doc.scrollHeight - window.innerHeight);
    return Math.max(0, Math.min(100, Math.round((scrollTop / maxHeight) * 100)));
  }

  function onClick(event) {
    const node = event.target?.closest?.('a,button');
    if (!node) return;
    if (node.matches('a[data-care-call]')) {
      postEvent({ eventType: 'care_call_tap' }, true);
      return;
    }
    const text = (node.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 80);
    postEvent({ eventType: 'click', eventValue: text || node.tagName.toLowerCase() });
  }

  function onScroll() {
    const depth = computeScrollDepth();
    if (depth > maxScroll) maxScroll = depth;
    const step = SCROLL_STEPS.find((d) => d > lastScrollSent && depth >= d);
    if (!step) return;
    lastScrollSent = step;
    postEvent({ eventType: 'scroll', scrollDepth: step, eventValue: `${step}%` });
  }

  function onPageHide() {
    postEvent({
      eventType: 'page_exit',
      durationMs: Date.now() - pageStart,
      scrollDepth: maxScroll,
      eventValue: 'page_exit'
    }, true);
  }

  function startTracking() {
    if (started) return;
    if (isAnalyticsExcluded()) return;
    started = true;

    const params = new URLSearchParams(location.search);
    const googleAd = ['gclid','gbraid','wbraid'].some(k => params.get(k)) ||
      (params.get('utm_source') === 'google' && params.get('utm_medium') === 'cpc');
    postEvent({ eventType: 'page_view', eventValue: document.title.slice(0, 120) });
    if (googleAd) postEvent({ eventType: 'google_ad_arrival' });

    const form = document.querySelector('form[action="search-results.html"], form[data-city-request]');
    if (form) {
      const placement = form.hasAttribute('data-city-request') ? 'city' : 'standalone';
      const pilot = placement === 'city' && /^\/hospice-care\/(phoenix|tucson)-az\/?$/.test(location.pathname);
      const signal = eventType => postEvent({ eventType, eventValue: placement }, true);
      let viewed = false;
      let entered = false;
      let invalid = false;
      let observer;
      const view = () => {
        if (viewed || window.bhhhConsentGranted === false) return;
        viewed = true;
        observer?.disconnect();
        signal('care_form_view');
        if (pilot) signal('care_pilot_view');
      };
      // Observe the first field, even if the rest of the form is below the fold.
      const firstField = form.querySelector('input[name="zip"]') || form;
      if (window.IntersectionObserver) {
        observer = new window.IntersectionObserver(entries => {
          if (entries.some(e => e.isIntersecting && e.intersectionRatio >= 0.5)) view();
        }, {threshold: 0.5});
        observer.observe(firstField);
      } else {
        const checkView = () => {
          const rect = firstField.getBoundingClientRect();
          if (rect.height && rect.bottom > 0 && rect.top < window.innerHeight) view();
          if (viewed) window.removeEventListener('scroll', checkView);
        };
        window.addEventListener('scroll', checkView, {passive:true});
        checkView();
      }
      const start = () => {
        if (entered || window.bhhhConsentGranted === false) return;
        view();
        entered = true;
        signal('care_form_start');
      };
      // Only fixed step labels, once per event and step. Do not inspect values,
      // validation messages, checkbox state or which care option was chosen.
      const fields = new Map([['zip','area'],['timeline','timing'],['contactPhone','phone'],
        ['consent','permission'],['contactEmail','optional'],['contactName','optional']]);
      const sent = new Set();
      const fieldSignal = (eventType, e) => {
        const eventValue = fields.get(e?.target?.name);
        const key = eventType + '/' + eventValue;
        if (!eventValue || sent.has(key) || window.bhhhConsentGranted === false) return;
        sent.add(key);
        postEvent({eventType, eventValue}, true);
      };
      let edited = false;
      const onEdit = e => {
        if (window.bhhhConsentGranted === false) return;
        start();
        fieldSignal('care_field_edit', e);
        if (pilot && !edited && ['timeline','contactPhone','contactEmail','contactName'].includes(e?.target?.name)) {
          edited = true;
          signal('care_callback_start');
        }
      };
      form.addEventListener('input', onEdit);
      form.addEventListener('change', onEdit);
      form.addEventListener('invalid', e => {
        fieldSignal('care_field_error', e);
        if (invalid || window.bhhhConsentGranted === false) return;
        view();
        invalid = true;
        signal('care_form_invalid');
      }, true);
      form.addEventListener('submit', () => {
        start();
        postEvent({ eventType: 'form_submit_initial', eventValue: form.id }, true);
      });
    }

    document.addEventListener('click', onClick, { passive: true });
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('pagehide', onPageHide);
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') onPageHide();
    });

    window.trackBhhhEvent = (eventType, data = {}) => {
      if (!started) return;
      postEvent({ eventType, ...data });
    };
  }

  let consent;
  try { consent = localStorage.getItem('bhhh_cookie_consent_v1'); } catch (_) {}
  if ((consent === 'granted' || window.bhhhConsentGranted === true) && !isAnalyticsExcluded()) {
    startTracking();
    postEvent({ eventType: 'consent_granted', eventValue: 'stored' });
  }

  window.addEventListener('bhhh:consent', (e) => {
    const state = e?.detail?.state;
    if (state === 'granted' && !isAnalyticsExcluded()) {
      startTracking();
      postEvent({ eventType: 'consent_granted', eventValue: 'banner' });
    }

  });
})();
