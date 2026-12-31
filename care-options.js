// A coverage lookup sends only the ZIP. After a preview, matching can remove
// recipients but cannot add new ones.
(() => {
  const scope = document.querySelector('select[name="careScope"]');
  if (!scope) return;
  const form = scope.form;
  const {zip, consent} = form.elements;
  if (!zip || !consent) return;
  const fromSearch = new URLSearchParams(location.search).get('care');
  if (location.pathname === '/search.html') {
    if (fromSearch && careScopeLabel(fromSearch)) scope.value = fromSearch;
  }
  const panel = form.querySelector('.scope-preview');
  const status = form.querySelector('#zip-status');
  const button = panel.querySelector('button');
  const message = panel.querySelector('[data-summary]');
  const details = panel.querySelector('details');
  const list = panel.querySelector('ul');
  const submit = form.querySelector('button[type="submit"]');
  const initialText = submit?.firstChild?.nodeValue;
  const ids = document.createElement('input');
  ids.type = 'hidden';
  ids.name = 'previewIds';
  ids.disabled = true;
  form.appendChild(ids);
  let records, active, checkedZip, scheduled;
  let requestedList = false;
  function track(event) {
    if (!status) return;
    try { window.trackBhhhEvent?.(event); } catch (_) { /* Analytics is optional. */ }
  }
  const reset = () => {
    clearTimeout(scheduled);
    active?.abort();
    active = null;
    requestedList = false;
    if (status) status.textContent = '';
    checkedZip = records = undefined;
    button.disabled = false;
    button.hidden = false;
    ids.disabled = true;
    consent.checked = false;
    details.hidden = true;
    details.open = false;
    message.textContent = '';
    if (initialText && form.dataset.zipFirst === undefined) submit.firstChild.nodeValue = initialText;
    list.replaceChildren();
  };
  function show() {
    if (!records) return;
    const matches = records.filter(p => matchesCareScope(p, scope.value));
    ids.value = matches.map(p => p.id).join(',');
    ids.disabled = false;
    const n = matches.length;
    if (status) {
      const label = scope.value === 'hospice' ? 'hospice ' : '';
      status.textContent = n ? n + ' ' + label + (n === 1 ? 'location matches' : 'locations match')
        : '';
      // An automatic check must not expand the list, move the form or undo
      // consent given while the request was pending.
      if (!requestedList) return;
    }
    details.hidden = !n;
    details.open = !!status && !!n;
    details.querySelector('summary').textContent = 'See matching locations (' + n + ')';
    list.replaceChildren(...matches.map(p => {
      const item = document.createElement('li');
      const type = ['hospice','palliative','home'].find(s => matchesCareScope(p,s));
      item.textContent = p.name + (type ? ' · ' + careScopeLabel(type) : '');
      return item;
    }));
    message.textContent = n ? 'Only these locations may receive this request. Each confirms availability.'
      : 'Best Hospice can review your request and follow up by phone.';
    if (initialText) submit.firstChild.nodeValue = initialText;
  }
  function preview(data) {
    if (!Array.isArray(data?.locations) || data.locations.length !== data.total ||
        !data.locations.every(p => p.id && typeof p.name === 'string')) return false;
    records = data.locations;
    checkedZip = zip.value;
    show();
    return true;
  }
  form.addEventListener('coverage-preview', event => {
    reset();
    requestedList = true;
    button.hidden = preview(event.detail);
  });
  scope.addEventListener('change', () => {
    consent.checked = false;
    show();
  });
  zip.addEventListener('input', () => {
    reset();
    scheduleCheck();
  });
  form.addEventListener('reset',reset);
  document.addEventListener('submit',event => {
    if (event.target !== form || form.dataset.step === 'zip') return;
    if (active && requestedList) {
      event.preventDefault();
      event.stopImmediatePropagation();
      message.textContent = 'Please wait while we check coverage.';
      return;
    }
    if (records && checkedZip !== zip.value) {
      event.preventDefault();
      event.stopImmediatePropagation();
      reset();
      message.textContent = 'Your ZIP changed. Please check the new ZIP and confirm your choice.';
    }
  }, true);
  if (!window.fetch || !window.AbortController) return;
  panel.hidden = false;
  function scheduleCheck() {
    if (!status || !window.fetch || !window.AbortController || !/^\d{5}$/.test(zip.value)) return;
    clearTimeout(scheduled);
    scheduled = setTimeout(() => {
      if (!active && !records && /^\d{5}$/.test(zip.value)) lookup();
    }, 220);
  }
  async function lookup() {
    const value = zip.value;
    const controller = new AbortController();
    active = controller;
    if (status) status.textContent = 'Checking your ZIP…';
    else message.textContent = 'Checking coverage…';
    track('care_zip_check');
    const timer = setTimeout(() => controller.abort(),8500);
    try {
      const response = await fetch('/api/search/coverage-preview',{
        method:'POST', headers:{'Content-Type':'application/json'}, cache:'no-store',
        body:JSON.stringify({zip:value,locations:true}),signal:controller.signal
      });
      if (!response.ok) throw Error();
      const data = await response.json();
      if (active !== controller || zip.value !== value) return;
      if (!preview(data)) throw Error();
      button.hidden = requestedList;
      track(data.total ? 'care_zip_result' : 'care_zip_empty');
    } catch {
      if (active === controller && zip.value === value) {
        track('care_zip_error');
        if (status) {
          message.textContent = '';
          status.textContent = 'We’ll check when you submit.';
        } else message.textContent = 'Unable to preview locations. Retry or submit to check your selection.';
        requestedList = false;
      }
    } finally {
      clearTimeout(timer);
      if (active === controller) {
        active = null;
        button.disabled = false;
      }
    }
  }
  button.addEventListener('click', () => {
    if (!zip.reportValidity()) return;
    clearTimeout(scheduled);
    if (records && checkedZip !== zip.value) reset();
    requestedList = true;
    consent.checked = false;
    if (records) {
      show();
      button.hidden = true;
      return;
    }
    button.disabled = true;
    if (!active) return lookup();
  });

  window.addEventListener('pageshow',e => {
    if (e.persisted) reset();
    scheduleCheck();
  });
  scheduleCheck();
})();
