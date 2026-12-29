// Progressive enhancement. The existing callback form still works if this script fails.
(() => {
  const form = document.querySelector('form[data-zip-first]');
  if (!form || !window.fetch || !window.AbortController) return;
  const get = s => form.querySelector(s);
  const zip = get('[name="zip"]');
  const consent = get('[name="consent"]');
  const submit = get('button[type="submit"]');
  if (submit.disabled) return; // The normal handoff must be ready before preview.
  const check = get('[data-check-zip]');
  const skip = get('[data-skip-preview]');
  const status = get('[data-zip-status]');
  const title = get('#zip-match-title');
  const explanation = get('[data-match-explanation]');
  const intro = get('.zip-intro');
  const actions = get('.zip-actions');
  const result = get('.zip-result');
  const details = [...form.querySelectorAll('select,input:not([name="zip"]):not([name="previewIds"]),button[type="submit"]')];
  let verifiedZip = '';
  let busy = false;
  const track = event => {
    try { window.trackBhhhEvent?.(event); } catch (_) {}
  };
  function stage(first) {
    form.dataset.step = first ? 'zip' : 'callback';
    form.setAttribute('aria-labelledby',first ? 'zip-intro-title' : 'zip-match-title');
    intro.hidden = actions.hidden = !first;
    result.hidden = first;
    zip.readOnly = !first;
    for (const input of details) input.disabled = first;
    consent.checked = false;
    if (first) form.querySelector('[name="careScope"]').value = 'hospice';
    skip.hidden = true;
    status.textContent = '';
  }
  function reveal(counts) {
    verifiedZip = zip.value;
    if (!counts) {
      title.textContent = 'Request help in ' + verifiedZip;
      explanation.textContent = 'We couldn’t preview coverage. We’ll check again when you submit.';
    } else if (!counts.total) {
      title.textContent = 'No current matches for ' + verifiedZip;
      explanation.textContent = 'You can still ask Best Hospice to look for care. If there’s no match when you submit, our team will receive your request.';
    } else {
      const n = counts.hospice;
      const other = counts.total - n;
      title.textContent = n ? n + ' hospice ' + (n === 1 ? 'location matches ' : 'locations match ') + verifiedZip
        : 'No hospice locations match ' + verifiedZip;
      explanation.textContent = (other ? other + ' other care ' + (other === 1 ? 'location matches' : 'locations match') + (n ? ' too. ' : '. ') : '') +
        'Start with hospice only, or choose another option below.';
    }
    get('.city-match-note').textContent = 'No one has been contacted yet. We check coverage again when you submit.';
    submit.firstChild.nodeValue = counts && !counts.hospice ? 'Ask Best Hospice for help ' : 'Request a free callback ';
    stage(false);
    form.dispatchEvent(new CustomEvent('coverage-preview',{detail:counts}));
    title.focus({preventScroll:true});
    form.scrollIntoView({block:'nearest'});
  }
  function edit() {
    verifiedZip = '';
    stage(true);
    zip.focus();
    zip.select();
  }
  async function lookup() {
    if (busy || verifiedZip || !zip.reportValidity()) return;
    const requested = zip.value;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8500);
    busy = true;
    zip.readOnly = true;
    check.disabled = true;
    status.textContent = 'Checking local coverage…';
    skip.hidden = true;
    track('care_zip_check');
    let counts;
    try {
      const response = await window.fetch('/api/search/coverage-preview', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({zip:requested,locations:true}), signal:controller.signal, cache:'no-store'
      });
      if (!response.ok) throw Error('No preview');
      const data = await response.json();
      if (!Number.isInteger(data.total) || !Number.isInteger(data.hospice) ||
          data.hospice < 0 || data.hospice > data.total) throw Error('Invalid preview');
      counts = data;
    } catch (_) {
      track('care_zip_error');
    } finally {
      clearTimeout(timer);
      busy = false;
      check.disabled = false;
      zip.readOnly = false;
    }
    if (zip.value !== requested) return edit();
    if (!counts) {
      status.textContent = 'We couldn’t check this ZIP. Check the number and try again, or continue to request help.';
      skip.hidden = false;
      return;
    }
    track(counts.total ? 'care_zip_result' : 'care_zip_empty');
    reveal(counts);
  }
  // The first step, including keyboard submission, can only check coverage.
  document.addEventListener('submit', event => {
    if (event.target !== form || (verifiedZip && zip.value === verifiedZip)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (verifiedZip) edit();
    else lookup();
  }, true);
  zip.addEventListener('keydown', event => {
    if (event.key === 'Enter') { event.preventDefault(); lookup(); }
  });
  zip.addEventListener('input', () => { skip.hidden = true; status.textContent = ''; });
  check.addEventListener('click',lookup);
  skip.addEventListener('click',() => { if (!busy && zip.reportValidity()) reveal(null); });
  get('[data-change-zip]').addEventListener('click',edit);
  window.addEventListener('pageshow', event => { if (event.persisted) edit(); });
  stage(true);
})();
