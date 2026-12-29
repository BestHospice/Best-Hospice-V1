(() => {
  const CONSENT_KEY = 'bhhh_cookie_consent_v1';
  let value;
  try { value = localStorage.getItem(CONSENT_KEY); } catch (_) {}

  function applyConsent(state) {
    const granted = state === 'granted';
    window.bhhhConsentGranted = granted;
    window.dispatchEvent(new CustomEvent('bhhh:consent', { detail: { state } }));
  }

  if (value === 'granted' || value === 'denied') {
    applyConsent(value);
    return;
  }

  function renderBanner() {
    const bar = document.createElement('div');
    bar.setAttribute('role', 'dialog');
    bar.setAttribute('aria-label', 'Cookie consent');
    bar.setAttribute('aria-live', 'polite');
    Object.assign(bar.style, {
      position: 'fixed',
      left: '16px',
      right: '16px',
      bottom: '16px',
      zIndex: '2147483646',
      background: '#0b1220',
      color: '#fff',
      borderRadius: '12px',
      padding: '12px',
      boxShadow: '0 12px 30px rgba(0,0,0,0.25)',
      fontFamily: 'Sora, Segoe UI, sans-serif',
      fontSize: '14px'
    });

    bar.innerHTML = `
      <div style="display:flex; gap:12px; align-items:flex-start; justify-content:space-between; flex-wrap:wrap;">
        <div style="max-width:780px; line-height:1.45;">
          We use cookies and analytics to improve your experience and measure site performance.
          See our <a href="/privacy.html" style="color:#7dd3fc; text-decoration:underline;">Privacy Policy</a> and
          <a href="/cookie-policy.html" style="color:#7dd3fc; text-decoration:underline;">Cookie Policy</a>.
        </div>
        <div style="display:flex; gap:8px;">
          <button id="bhhh-consent-deny" style="border:1px solid #334155; background:#111827; color:#fff; border-radius:8px; padding:8px 12px; font-weight:600; cursor:pointer;">Decline</button>
          <button id="bhhh-consent-allow" style="border:1px solid #0f766e; background:#0f766e; color:#fff; border-radius:8px; padding:8px 12px; font-weight:700; cursor:pointer;">Accept</button>
        </div>
      </div>
    `;

    // On request pages keep both choices accessible without covering a field.
    const slot = document.querySelector('[data-care-cookies]');
    if (slot) {
      bar.setAttribute('role','group');
      bar.style.cssText = 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:6px 12px;background:#e9f0eb;color:#183f38;padding:8px 12px;border-radius:12px;font:14px/1.4 sans-serif;text-align:left';
      bar.innerHTML = `
        <span style="flex:1 1 190px">Allow optional <a href="/cookie-policy.html" style="color:inherit;text-decoration:underline">cookies</a> for analytics and ads? <a href="/privacy.html" style="color:inherit;text-decoration:underline">Privacy</a></span>
        <div style="display:flex;gap:8px">
          <button type="button" id="bhhh-consent-deny">Decline</button>
          <button type="button" id="bhhh-consent-allow">Accept</button>
        </div>`;
      for (const button of bar.querySelectorAll('button')) {
        button.style.cssText = 'background:#fff;color:#184d41;border:1px solid #829e91;border-radius:9px;min-height:40px;padding:6px 14px;font:600 14px sans-serif;cursor:pointer';
      }
    }
    (slot || document.body).appendChild(bar);

    const acceptBtn = bar.querySelector('#bhhh-consent-allow');
    const denyBtn = bar.querySelector('#bhhh-consent-deny');

    acceptBtn?.addEventListener('click', () => {
      try { localStorage.setItem(CONSENT_KEY, 'granted'); } catch (_) {}
      applyConsent('granted');
      bar.remove();
    });

    denyBtn?.addEventListener('click', () => {
      try { localStorage.setItem(CONSENT_KEY, 'denied'); } catch (_) {}
      applyConsent('denied');
      bar.remove();
    });
  }

  window.addEventListener('DOMContentLoaded', renderBanner, { once: true });
})();
