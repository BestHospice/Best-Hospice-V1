// Local filtering only. Queries never leave the browser or enter the URL.
(() => {
  const box = document.querySelector('.az-agencies');
  if (!box) return;
  const field = box.querySelector('[data-az-find]');
  const input = field.querySelector('input');
  const status = field.querySelector('[role=status]');
  const rows = Array.from(box.querySelectorAll('tbody tr'), row => ({row, label:row.querySelector('th').textContent.toLowerCase()}));
  function filter() {
    const words = input.value.trim().toLowerCase().split(/\s+/);
    let shown = 0;
    for (const {row,label} of rows) {
      row.hidden = !words.every(w => label.includes(w));
      if (!row.hidden) shown++;
    }
    status.textContent = shown ? shown+' of '+rows.length+' shown' : 'No matches. Try part of the name or clear your search.';
  }
  input.addEventListener('input',filter);
  box.addEventListener('toggle',()=>{ if (box.open) filter(); });
  field.hidden = false;
  filter();
  function openLink() {
    if (location.hash === '#agency-scores') box.open = true;
  }
  window.addEventListener('hashchange',openLink);
  openLink();

  // Read the same public cells as the full table. Keep the choices local,
  // independent of the ZIP lookup, the callback form and the name filter.
  const pair = document.querySelector('.az-pair');
  if (!pair || rows.length < 2) return;
  const selects = [...pair.querySelectorAll('select')];
  const output = pair.querySelector('[data-pair-result]');
  const announcement = pair.querySelector('[data-pair-status]');
  const agencies = rows.map(({row}) => ({
    name: row.cells[0].firstChild.textContent.trim() + ' · ' + row.cells[0].querySelector('div').textContent.trim(),
    scores: Array.from(row.cells).slice(1).map(cell => cell.textContent.trim())
  }));
  const measures = ['Care Index (out of 10)', 'Visits in final days', 'Family stars (out of 5)', 'Would recommend'];
  function updatePair() {
    output.replaceChildren();
    for (const select of selects) {
      const other = selects.find(item => item !== select);
      for (const option of select.options) option.disabled = !!option.value && option.value === other.value;
    }
    const [a,b] = selects.map(el => agencies[el.value]);
    if (!a || !b || a === b) {
      announcement.textContent = a || b ? 'Choose a different hospice in the other list.' : '';
      return;
    }
    const table = document.createElement('table');
    table.createCaption().textContent = 'Medicare results for your two choices';
    const head = table.createTHead().insertRow();
    for (const name of ['Measure', a.name, b.name]) {
      const th = document.createElement('th');
      th.scope = 'col';
      th.textContent = name;
      head.append(th);
    }
    const body = table.createTBody();
    measures.forEach((label,i) => {
      const row = body.insertRow();
      const th = document.createElement('th');
      th.scope = 'row';
      th.textContent = label;
      row.append(th);
      for (const agency of [a,b]) row.insertCell().textContent = agency.scores[i];
    });
    output.append(table);
    announcement.textContent = 'Comparison ready. Confirm each team can visit your address.';
  }
  for (const select of selects) {
    agencies.forEach(({name},i) => select.add(new Option(name,String(i))));
    select.addEventListener('change',updatePair);
  }
  pair.hidden = false;
  updatePair();
})();
