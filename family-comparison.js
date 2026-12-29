'use strict';
(() => {
  const el = id => document.getElementById(id);
  // The same comparison runs in our directories, isolated from contact forms
  // and tracking scripts. Only the frame height changes on the parent page.
  const frame = location.hash === '#directory-search' ? window.frameElement : null;
  if (frame?.classList.contains('cms-zip')) {
    document.body.classList.add('directory-view');
    for (const a of document.links) a.target = '_top';
    const main = document.querySelector('main');
    new ResizeObserver(() => {
      frame.style.height = Math.ceil(main.getBoundingClientRect().height) + 2 + 'px';
    }).observe(main);
  }
  const selectors = [el('left'), el('right')];
  const compareNames = new Intl.Collator('en-US', { sensitivity: 'base' });
  const month = new Intl.DateTimeFormat('en-US', { month: 'short', year: 'numeric', timeZone: 'UTC' });
  const title = name => name.toLowerCase().replace(/(^|[^a-z'’])([a-z])/g, (_, a, b) => a + b.toUpperCase())
    .replace(/\b(llc|pllc|lp|llp|vna|va|vitas|bayada|upmc|ucla|ucsf|nyu|usa)\b/gi, word => word.toUpperCase());
  const phrase = period => month.format(new Date(period.start)) + ' to ' + month.format(new Date(period.end));
  const countText = n => n + (n === 1 ? ' hospice' : ' hospices');
  const officeLabel = row => title(row.city) + ', ' + row.state + ' ' + row.zip;
  const carePath = '/search.html?care=hospice#search-form';
  let request;
  let records = [];
  let listRows = [];

  async function loadZip(zip, signal) {
    const response = await fetch('/api/public/hospice-comparison', {
      method: 'POST', credentials: 'omit', cache: 'no-store', signal,
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ zip })
    });
    if (!response.ok) throw new Error('Lookup unavailable');
    return response.json();
  }

  function announce(message, error = false) {
    el('notice').setAttribute('role', error ? 'alert' : 'status');
    el('notice').textContent = message;
  }

  function reset() {
    request?.abort();
    request = undefined;
    el('lookup').removeAttribute('aria-busy');
    el('comparison').hidden = el('tip').hidden = true;
    el('intro').hidden = false;
    el('care').setAttribute('href', carePath);
    el('directory').open = false;
    el('filter').value = '';
    records = listRows = [];
    for (const node of [...selectors, el('results'), el('offices')]) node.replaceChildren();
    announce('');
  }

  function scoreCard(row) {
    const card = el('card').content.firstElementChild.cloneNode(true);
    card.querySelector('h3').textContent = title(row.name);
    card.querySelector('.office').textContent = 'Office in ' + officeLabel(row);
    const [percent, stars] = card.querySelectorAll('strong');
    percent.textContent = row.recommend == null ? 'Unavailable' : row.recommend + '%';
    if (row.recommend == null) percent.className = 'unavailable';
    if (row.stars == null) {
      stars.textContent = 'Unavailable';
      stars.className = 'unavailable';
    } else {
      const icon = document.createElement('span');
      icon.setAttribute('aria-hidden', 'true');
      icon.className = 'stars';
      icon.textContent = '★'.repeat(row.stars) + '☆'.repeat(5 - row.stars);
      const rating = document.createElement('span');
      rating.className = 'startext';
      rating.textContent = row.stars + ' of 5';
      stars.append(icon, rating);
    }
    return card;
  }

  function align() {
    if (el('comparison').hidden) return;
    for (const selector of ['h3','.office','.metric:nth-of-type(1)','.metric:nth-of-type(2)']) {
      const cells = [...el('results').querySelectorAll(selector)];
      if (cells.length !== 2) continue;
      cells.forEach(cell => cell.style.minHeight = '');
      const height = Math.max(...cells.map(cell => cell.offsetHeight));
      cells.forEach(cell => cell.style.minHeight = height + 'px');
    }
  }

  function drawPair() {
    const selected = selectors.map(s => s.selectedIndex);
    for (const [side, select] of selectors.entries()) {
      for (const option of select.options) option.disabled = option.index === selected[1-side];
    }
    const pair = records.length === 1 ? records : selected.map(index => records[index]);
    el('results').classList.toggle('solo', pair.length === 1);
    el('results').replaceChildren(...pair.map(scoreCard));
    el('missing').hidden = pair.every(row => row.recommend != null && row.stars != null);
    listRows.forEach(({buttons}, index) => buttons.forEach((button, side) => {
      button.setAttribute('aria-pressed', String(index === selected[side]));
    }));
    align();
  }

  function filter() {
    const term = el('filter').value.trim().toLowerCase();
    let visible = 0;
    for (const { tr, search } of listRows) {
      tr.hidden = !search.includes(term);
      if (!tr.hidden) visible++;
    }
    el('visibleCount').textContent = visible ? 'Showing ' + visible + ' of ' + records.length
      : 'No names or office cities match. Try a shorter search.';
  }

  function choose(index, side) {
    if (selectors[1-side].selectedIndex === index) {
      selectors[1-side].selectedIndex = selectors[side].selectedIndex;
    }
    selectors[side].selectedIndex = index;
    drawPair();
    selectors[side].focus({ preventScroll:true });
    el('resultsTitle').scrollIntoView({ block:'start' });
  }

  function buildDirectory() {
    listRows = records.map((row, index) => {
      const tr = document.createElement('tr');
      const heading = document.createElement('th');
      heading.scope = 'row';
      heading.textContent = title(row.name);
      const office = document.createElement('small');
      office.textContent = 'Office in ' + officeLabel(row) + ' · CMS ' + row.ccn;
      const actions = document.createElement('div');
      actions.className = 'row-actions';
      const buttons = ['A','B'].map((letter, side) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.setAttribute('aria-label', 'Use ' + title(row.name) + ' (' + row.ccn + ') as hospice ' + letter);
        button.textContent = 'Set ' + letter;
        button.addEventListener('click', () => choose(index, side));
        actions.append(button);
        return button;
      });
      heading.append(office, actions);
      tr.append(heading);
      tr.insertCell().textContent = row.stars == null ? 'Unavailable' : row.stars + '/5';
      tr.insertCell().textContent = row.recommend == null ? 'Unavailable' : row.recommend + '%';
      return { tr, buttons, search: [row.name,row.city,row.state,row.ccn].join(' ').toLowerCase() };
    });
    el('offices').replaceChildren(...listRows.map(row => row.tr));
    filter();
  }

  function render(zip, { release, offices, periods, awaitingScores }) {
    if (!Array.isArray(offices) || !periods || !/^\d{4}-\d{2}-\d{2}$/.test(release)) throw new Error('Invalid response');
    records = offices.slice().sort((a,b) => compareNames.compare(a.name,b.name) || a.ccn.localeCompare(b.ccn));
    const total = records.length;
    const multi = total > 1;
    el('intro').hidden = true;
    el('comparison').hidden = false;
    el('resultsTitle').textContent = total ? countText(total) + ' listed for ' + zip : 'No CMS listings found for ' + zip;
    el('care').setAttribute('href', '/search.html#care-zip=' + zip);
    el('tip').hidden = total === 0;
    el('tip').querySelector('h2').textContent = multi ? 'One question to ask both teams' : 'One question to ask the team';
    el('pick').hidden = el('directory').hidden = !multi;
    el('missing').hidden = true;
    const dates = ['CMS release ' + month.format(new Date(release)) + '.'];
    if (periods.recommend) dates.push('Recommendations cover ' + phrase(periods.recommend) + '.');
    if (periods.stars) dates.push('Stars cover ' + phrase(periods.stars) + '.');
    el('periods').textContent = dates.join(' ');
    let description = 'Check the ZIP where care is needed. An empty directory does not rule out local care. You can still check our participating network below.';
    if (total === 1) description = 'We found one Medicare record for this ZIP. Confirm current coverage and availability with the hospice.';
    if (multi) {
      const complete = officesWith(row => row.stars != null && row.recommend != null);
      const recommend = officesWith(row => row.recommend != null);
      const stars = officesWith(row => row.stars != null);
      const choices = [complete, recommend, stars].find(indices => indices.length >= 2);
      description = choices === complete
        ? 'We start with the first two alphabetically with both scores. Confirm service at the care address before deciding.'
        : choices ? 'We start with the first two alphabetically with a shared score. Some results are unavailable.'
        : 'No two hospices have the same measure available here. We start with the first two alphabetically.';
      const names = new Map();
      for (const row of records) names.set(row.name, (names.get(row.name) || 0) + 1);
      selectors.forEach((select, side) => {
        const options = records.map((row, i) => {
          const suffix = names.get(row.name) > 1 ? ' · ' + officeLabel(row) + ' · ' + row.ccn : '';
          return new Option(title(row.name) + suffix, i);
        });
        select.replaceChildren(...options);
        select.selectedIndex = choices ? choices[side] : side;
      });
      el('listTitle').textContent = 'Browse and search all ' + total + ' hospices';
      buildDirectory();
    }
    el('explain').textContent = awaitingScores
      ? 'Survey results for this directory update are not available here yet. You can still check hospice names and office locations.'
      : description;
    if (total) drawPair();
    el('resultsTitle').focus({ preventScroll: true });
    if (el('lookup').getBoundingClientRect().top > window.innerHeight * 0.23 || el('resultsTitle').getBoundingClientRect().top < 0) {
      el('lookup').scrollIntoView({block:'start'});
    }
  }

  function officesWith(test) {
    return records.flatMap((row,i) => test(row) ? [i] : []);
  }

  el('lookup').addEventListener('submit', async event => {
    event.preventDefault();
    reset();
    const zip = el('zip').value.trim();
    if (!/^[0-9]{5}$/.test(zip) || zip === '00000') {
      announce('Enter a valid five-digit ZIP code.',true);
      el('zip').focus();
      return;
    }
    const current = new AbortController();
    request = current;
    const timer = setTimeout(() => current.abort(), 12000);
    el('lookup').setAttribute('aria-busy','true');
    announce('Checking Medicare records…');
    try {
      const data = await loadZip(zip, current.signal);
      if (request !== current) return;
      announce('');
      render(zip, data);
    } catch {
      if (current === request) {
        reset();
        announce('We could not load Medicare data. Please try again, or use Find care below to check for participating providers.', true);
      }
    } finally {
      clearTimeout(timer);
      if (request === current) {
        el('lookup').removeAttribute('aria-busy');
        request = undefined;
      }
    }
  });
  el('zip').addEventListener('input', reset);
  el('filter').addEventListener('input', filter);
  selectors.forEach(s => s.addEventListener('change', drawPair));
  window.addEventListener('resize', align);
  el('lookup').hidden = false;
})();
