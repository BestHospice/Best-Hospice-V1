// A preview is voluntary and never sends contact information. If a list is
// shown, subsequent matching may remove recipients but must not add new ones.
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
  let records, active, checkedZip;
  const reset = () => {
    active?.abort();
    active = null;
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
    consent.checked = false;
    if (!records) return;
    const matches = records.filter(p => matchesCareScope(p, scope.value));
    ids.value = matches.map(p => p.id).join(',');
    ids.disabled = false;
    const n = matches.length;
    details.hidden = !n;
    details.open = false;
    details.querySelector('summary').textContent = 'See matching locations (' + n + ')';
    list.replaceChildren(...matches.map(p => {
      const item = document.createElement('li');
      const type = ['hospice','palliative','home'].find(s => matchesCareScope(p,s));
      item.textContent = p.name + (type ? ' · ' + careScopeLabel(type) : '');
      return item;
    }));
    message.textContent = n ? 'Only these locations may receive this request. Each confirms availability.'
      : 'No locations match this choice. Best Hospice can still help look for care.';
    if (initialText) submit.firstChild.nodeValue = n ? initialText : 'Ask Best Hospice for help ';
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
    button.hidden = preview(event.detail);
  });
  scope.addEventListener('change',show);
  zip.addEventListener('input',reset);
  form.addEventListener('reset',reset);
  document.addEventListener('submit',event => {
    if (event.target !== form || form.dataset.step === 'zip') return;
    if (active) {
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
  button.addEventListener('click',async () => {
    if (!zip.reportValidity() || active) return;
    const value = zip.value;
    const controller = new AbortController();
    active = controller;
    button.disabled = true;
    message.textContent = 'Checking coverage…';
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
      button.hidden = true;
    } catch {
      if (active === controller) message.textContent = 'Unable to preview locations. Retry or submit to check your selection.';
    } finally {
      clearTimeout(timer);
      if (active === controller) {
        active = null;
        button.disabled = false;
      }
    }
  });

  window.addEventListener('pageshow',e => {
    if (e.persisted) { reset(); button.hidden = false; }
  });
})();
