(() => {
  'use strict';
  const el = id => document.getElementById(id);
  const key = 'provider_jwt';
  const token = localStorage.getItem(key);
  const routes = {
    leads: ['Open leads', 'provider-dashboard-home.html#leads'],
    report: ['Open report', 'provider-report.html'],
    quality: ['Review quality', 'provider-intelligence.html?from=report#Quality']
  };
  const next = new URLSearchParams(location.search).get('next');
  const destination = Object.hasOwn(routes, next) ? routes[next] : null;
  const signIn = 'provider-dashboard.html?next=' + (destination ? next : 'overview');
  function leave(expired) {
    if (localStorage.getItem(key) === token) localStorage.removeItem(key);
    window.location.replace(expired ? signIn + '&expired=1' : 'provider-dashboard.html');
  }
  el('logout').onclick = () => leave(false);
  window.addEventListener('storage', event => {
    if (!event.key || event.key === key) window.location.reload();
  });
  window.addEventListener('pageshow', event => { if (event.persisted) window.location.reload(); });
  if (!token) return window.location.replace(signIn);

  async function request(path, body) {
    const res = await fetch(path, { signal: !body && typeof AbortSignal.timeout === 'function' ? AbortSignal.timeout(15000) : undefined,
      method:body ? 'POST' : 'GET', cache:'no-store',
      headers:{ Authorization:'Bearer ' + token, 'Content-Type':'application/json' },
      body:body ? JSON.stringify(body) : undefined });
    if (res.status === 401) leave(true);
    const data = await res.json();
    if (!res.ok || localStorage.getItem(key) !== token) throw new Error('Request unavailable');
    return data;
  }
  function add(parent, tag, text, cls) {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    parent.append(node);
    return node;
  }
  const month = iso => new Date(iso.slice(0,7) + '-01T00:00:00Z')
    .toLocaleDateString('en-US',{month:'short',year:'numeric',timeZone:'UTC'});
  const percent = x => Number(x.toFixed(2)) + '%';
  const compared = m => Number.isFinite(m?.median);
  function measure(card,label,m) {
    const line = add(card,'div',null,'measure');
    add(line,'div',label);
    if (!m) return add(line,'small','No published result available');
    add(line,'b',percent(m.value),compared(m) && m.value < m.median ? 'behind' : '');
    if (compared(m)) {
      add(line,'span',' vs ' + percent(m.median) + ' median');
      add(line,'small',m.count + ' local peers' + (m.stable ? '' : ' · Limited or mixed overlap evidence'));
    } else add(line,'small','No reliable comparison available');
    if (m.period) add(line,'small',month(m.period.start) + ' to ' + month(m.period.end));
  }
  function briefing(groups, names) {
    const box = el('brief');
    const topics = [
      ['visits','visits in the final days of life','Ask the quality lead to review ten recent eligible stays with visits on just one of the final three days. Were planned visits missed, declined or recorded late? If shift changes caused missed visits, test a backup assignment and check ten more stays in 30 days.'],
      ['recommend','caregiver recommendations','Ask the experience lead to review recent caregiver feedback. If families describe unclear updates, agree who will call them next and check follow-through in 30 days.']
    ];
    for (const [key,label,check] of topics) {
      const item = groups.find(g => g[key]?.stable && g[key].value < g[key].median);
      if (!item) continue;
      const m = item[key];
      add(box,'div','For the next quality meeting','kicker');
      add(box,'h2',names(item) + ' · ' + label);
      add(box,'p',percent(m.value) + ' compared with a local median of ' + percent(m.median) + '. ' + check);
      box.hidden = false;
      return;
    }
    const strong = groups.find(g => g.recommend?.stable && g.recommend.value > g.recommend.median);
    if (strong) {
      add(box,'div','A strength to explore','kicker');
      add(box,'h2',names(strong) + ' · caregiver recommendations');
      add(box,'p',percent(strong.recommend.value) + ' compared with a local median of ' +
        percent(strong.recommend.median) + '. Ask which parts of the care experience families mention most often. Choose one practice to share at your next team meeting.');
      box.hidden = false;
    }
  }
  async function select(id, button) {
    const buttons = el('locations').querySelectorAll('button');
    buttons.forEach(b => b.disabled = true);
    button.textContent = 'Opening…';
    try {
      const result = await request('/api/provider/select',{ providerId:id });
      if (!result.ok) throw new Error();
      localStorage.setItem('bhActiveLocation', id);
      window.location.assign(destination ? destination[1] : 'provider-dashboard-home.html');
    } catch {
      buttons.forEach(b => b.disabled = false);
      button.textContent = 'Try opening again';
      el('status').textContent = 'We could not open that location. Please try again.';
    }
  }
  function render(data) {
    const { locations, groups, activity } = data;
    const byId = new Map(locations.map(p => [p.id,p]));
    const names = group => group.ids.map(id => byId.get(id).name).join(' / ');
    const date = activity ? month(data.month) : '';
    function stat(n,label) {
      const cell = add(el('summary'),'div');
      add(cell,'strong',n);
      add(cell,'span',label);
    }
    stat(locations.length,'Linked locations');
    if (data.cmsEnabled) stat(groups.length,'CMS certifications');
    if (activity) {
      stat(activity.sent,date + ' referrals');
      stat(activity.admitted,'Reported admissions');
    }
    if (destination) {
      el('office-title').textContent = 'Choose a location to continue';
      el('offices').style.order = '-1';
    }
    el('cohort').textContent = activity ?
      date + ' requests sent to each office. The total above counts each request once. Contact and admission reflect the latest recorded status.' :
      'Open a location to manage its referrals and settings.';
    for (const p of locations) {
      const card = add(el('locations'),'article',null,'paper');
      const row = add(card,'div',null,'row');
      const title = add(row,'div');
      add(title,'h3',p.name);
      add(title,'small',[p.address || [p.city,p.state].filter(Boolean).join(', '),
        data.cmsEnabled ? (p.ccn ? 'CCN ' + p.ccn : 'No verified hospice CMS match') : ''].filter(Boolean).join(' · '));
      const button = add(row,'button',destination ? destination[0] + ' →' : 'Open location →','primary');
      button.setAttribute('aria-label',button.textContent + ' ' + p.name + ' ' + p.city);
      button.onclick = () => select(p.id,button);
      if (p.openTasks) {
        add(card,'small', p.openTasks.length ? 'Open quality reviews' : 'No open quality reviews');
        for (const task of p.openTasks) add(card,'div',task.label+' · '+(task.status==='planned'?'Planned':'In progress')+' · Due '+task.due);
      }
      if (p.activity) {
        const counts = add(card,'div',null,'numbers');
        for (const [key,label] of [['sent','Sent'],['contacted','Contacted'],['admitted','Admitted'],['pending','Awaiting update']]) {
          add(counts,'span',label + ' ' + p.activity[key]);
        }
      }
    }
    el('quality').hidden = !data.cmsEnabled;
    el('method').textContent = groups.length ?
      'One result per Medicare certification. Medians use hospices serving at least one of the same ZIP codes, excluding linked certifications. Open a location for its full report.' :
      'No verified hospice certifications are available for these locations.';
    for (const g of groups) {
      const card = add(el('scores'),'article',null,'paper');
      add(card,'h3',names(g));
      add(card,'small','CCN ' + g.ccn + (g.release ? ' · CMS release ' + g.release : ''));
      if (g.shared) add(card,'p','Shared certification. These scores cover the entire certification.','hint');
      measure(card,'Visits in the final days of life',g.visits);
      measure(card,'Would definitely recommend',g.recommend);
    }
    briefing(groups,names);
    el('compare-offices').hidden = !data.cmsEnabled || !groups.length;
    el('print-overview').hidden = !data.cmsEnabled;
    el('print-overview').onclick = () => window.print();
    el('status').textContent = '';
    el('overview').hidden = false;
  }
  el('retry').onclick = () => window.location.reload();
  // Keep office access independent of the CMS and activity services.
  request('/api/provider/overview').then(render).catch(async () => {
    if (localStorage.getItem(key) !== token) return;
    el('retry').hidden = false;
    try {
      const { providers } = await request('/api/provider/locations');
      if (!providers?.length) throw new Error();
      el('locations').replaceChildren();
      render({ locations:providers, groups:[], cmsEnabled:false });
      el('summary').hidden = el('brief').hidden = true;
      el('status').textContent = 'The executive summary is temporarily unavailable. You can still open a location.';
    } catch {
      el('status').textContent = 'We could not load this overview. Please retry or contact support.';
    }
  });
})();
