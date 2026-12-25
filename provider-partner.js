(() => {
  const el = id => document.getElementById(id);
  const examples = [
    ['Visits in the final days of life', 78, 86, el('step').textContent],
    ['Comprehensive assessment at admission', 92, 96, 'Ask your intake lead to check ten assessments for recurring documentation gaps before the next team meeting.'],
    ['Would definitely recommend', 91, 84, 'Ask your patient experience lead which communication habits families mention most often. Share one example at the next team huddle.']
  ];
  const tabs = document.querySelectorAll('.switches button');
  tabs.forEach((tab, i) => tab.addEventListener('click', () => {
    tabs.forEach(t => t.setAttribute('aria-pressed', String(t === tab)));
    const [label, value, peer, step] = examples[i];
    el('metric').textContent = label;
    el('own-bar').style.width = el('own').textContent = value + '%';
    el('peer-bar').style.width = el('peers').textContent = peer + '%';
    el('gap').textContent = Math.abs(value - peer) + ' percentage points ' + (value > peer ? 'above' : 'below') + ' the median';
    el('step').textContent = step;
  }));

  const status = el('checkout-status');
  const select = el('location');
  const pay = el('pay');
  const form = el('purchase');
  const signin = el('signin');
  const plan = new URLSearchParams(location.search).get('plan');
  if (plan) {
    if (!['verified', 'partner'].includes(plan)) {
      status.textContent = 'That plan is no longer offered. Review the current Partner terms before choosing a location.';
    }
    location.hash = 'checkout';
  }
  const token = localStorage.getItem('provider_jwt');
  if (!token) return;
  const headers = { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' };
  const expired = () => {
    if (localStorage.getItem('provider_jwt') === token) localStorage.removeItem('provider_jwt');
    form.hidden = true;
    signin.hidden = false;
    status.textContent = 'Please sign in again to verify your locations.';
  };
  signin.hidden = true;
  async function load() {
    try {
      const response = await fetch('/api/provider/locations', { headers, cache: 'no-store' });
      if (response.status === 401) return expired();
      if (!response.ok) throw new Error();
      const { providers } = await response.json();
      if (!providers.length) {
        status.textContent = 'No locations are linked to this account. Contact us to add one.';
        return;
      }
      for (const p of providers) select.add(new Option([p.name, p.address].filter(Boolean).join(' · '), p.id));
      form.hidden = false;
      function review() {
        const p = providers.find(p => p.id === select.value);
        el('chosen').textContent = p ? [p.name, p.address].filter(Boolean).join(' · ') : '';
        status.textContent = p?.checkoutBlock || '';
        pay.disabled = !p || Boolean(p.checkoutBlock);
      }
      select.addEventListener('change', review);
      form.addEventListener('submit', async event => {
        event.preventDefault();
        if (!select.value || pay.disabled) return;
        select.disabled = pay.disabled = true;
        status.textContent = 'Opening Stripe…';
        try {
          const result = await fetch('/api/provider/billing', {
            method: 'POST', headers, body: JSON.stringify({ providerId: select.value, plan: 'verified' })
          });
          if (result.status === 401) return expired();
          const data = await result.json();
          if (result.ok && data.url && new URL(data.url).protocol === 'https:') {
            location.assign(data.url);
            return;
          }
          status.textContent = data.error || 'Checkout unavailable. Please check your dashboard.';
        } catch {
          status.textContent = 'Unable to confirm checkout. Check your dashboard before trying again.';
        }
        select.disabled = pay.disabled = false;
      });
    } catch {
      status.textContent = 'Could not load your locations. Refresh this page or contact provider support.';
    }
  }
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  load();
})();
