(() => {
  'use strict';
  const el = id => document.getElementById(id);
  const sample = new URLSearchParams(location.search).get('sample') === '1';
  const report = el('report');
  const month = el('month');
  const message = el('message');
  const escape = value => String(value ?? '').replace(/[&<>"']/g, char => '&#' + char.charCodeAt(0) + ';');
  const calendar = (date, short = false) => new Date(date).toLocaleDateString('en-US',
    { month: short ? 'short' : 'long', year: 'numeric', timeZone: 'UTC' });
  const day = date => new Date(date).toLocaleDateString('en-US', {month:'short',day:'numeric',year:'numeric',timeZone:'UTC'});
  const period = p => p ? day(p.start) + ' to ' + day(p.end) : 'Period unavailable';
  const num = value => Number(value.toFixed(2)).toLocaleString('en-US');
  const score = (m, value) => num(value) + (m.unit === '%' ? '%' : ' ' + escape(m.unit));
  const rank = m => m.peer ? (m.peer.ties ? 'tied ' : '') + m.peer.rank + ' of ' + (m.peer.total + 1) : 'Withheld';
  const gap = m => {
    const delta = m.value - m.peer.median;
    if (!delta) return 'At the peer median';
    const unit = m.unit === '%' ? 'percentage point' : m.code === 'SUMMARY_STAR_RATING' ? 'star' : 'point';
    return num(Math.abs(delta)) + ' ' + unit + (Math.abs(delta) === 1 ? '' : 's') + (delta > 0 ? ' above' : ' below') + ' median';
  };
  const plans = {
    H_011_01_OBSERVED: ['Clinical lead', 'Review ten recent cases for missed handoffs between weekday and weekend teams. Bring one handoff change to the next huddle.'],
    H_008_01_OBSERVED: ['Intake lead', 'Check ten admission assessments for missing documentation. Identify the most common omission and update the intake checklist.'],
    H_012_00_OBSERVED: ['Quality lead', 'Review the ten index indicators. Choose one weaker indicator and check the underlying records before proposing a change.'],
    H_012_02_OBSERVED: ['Nursing lead', 'Compare visit schedules with completed visits. Count unexplained gaps and review the escalation process for missed visits.'],
    H_012_03_OBSERVED: ['Intake lead', 'Review recent early live discharges for recurring intake or transition issues. Bring a summary of reasons to the team.'],
    H_012_04_OBSERVED: ['Care coordinator', 'Review transition plans for late live discharges. Identify where follow-up responsibility was unclear.'],
    H_012_09_OBSERVED: ['Scheduling lead', 'Compare weekend visits with documented needs. Check whether any missed coverage reflects scheduling or documentation.'],
    H_012_10_OBSERVED: ['Clinical lead', 'Review visit records near death against documented needs and preferences. Flag recurring handoff issues.'],
    SUMMARY_STAR_RATING: ['Experience lead', 'Group caregiver feedback by survey topic. Select one recurring communication issue and track follow-through.'],
    RECOMMEND_TBV: ['Experience lead', 'Identify repeated concerns in family feedback. Agree on a communication change and check for it at the next review.']
  };
  // Fictional data is used only when the public sample is explicitly requested.
  function example() {
    const measures = [
      ['H_011_01_OBSERVED','Visits in the final days of life',78,86,14,75],
      ['H_008_01_OBSERVED','Comprehensive assessment at admission',92,96,12,92],
      ['H_012_02_OBSERVED','Gaps in nursing visits',6,4,11,7],
      ['RECOMMEND_TBV','Would definitely recommend',91,84,3,91],
      ['H_012_00_OBSERVED','Care Index',9,9,6,9],
      ['SUMMARY_STAR_RATING','Family caregiver survey rating',4,4,5,4]
    ].map(([code,label,value,median,rank,old], i) => {
      const newer = i === 0 || i === 2;
      return { code, label, value, lower: i === 2, unit: i === 4 ? 'of 10' : i === 5 ? 'of 5 stars' : '%',
        period:{start:'2025-01-01',end:'2025-12-31'},
        peer:{rank,median,total:16,ties:i >= 4 ? 5 : 0,favorable:i < 3 ? false : i === 3 ? true : null},
        change:{kind:newer ? 'newer' : 'repeated', previous:{value:old,start:newer?'2024-10-01':'2025-01-01',end:newer?'2025-09-30':'2025-12-31'}} };
    });
    return { generated:'2026-12-01', location:'Desert Willow Hospice', address:'Tucson, AZ', month:'2026-11', priorMonth:'2026-10', months:['2026-11'],
      activity:{current:{matched:15,sent:12,contacted:6,admitted:3,closed:1,pending:2,failed:0},
        prior:{matched:11,sent:9,contacted:4,admitted:2,closed:1,pending:2,failed:0}},
      cms:{status:'ok', release:'2026-11-01', priorRelease:'2026-08-01', minimum:5, measures, omitted:0,
        priorities:measures.slice(0,3).map(m=>m.code), strengths:['RECOMMEND_TBV']} };
  }

  function activitySection(data) {
    if (!data.activity) return '<p>Referral reporting is unavailable for this location.</p>';
    const {current, prior} = data.activity;
    const metrics = [['matched','Families matched'],['sent','Referrals sent'],['admitted','Marked admitted'],['pending','No update logged']];
    const stats = metrics.map(([key,label]) => {
      const diff = current[key] - prior[key];
      return '<div><span>' + label + '</span><b>' + current[key] + '</b><small>' +
        (diff ? (diff > 0 ? '+' : '') + diff : 'No change') + ' vs ' + calendar(data.priorMonth, true) + '</small></div>';
    }).join('');
    return '<section><h2>Best Hospice activity</h2><div class="metrics">' + stats + '</div>' +
      (current.sent ? '<p class="line"><b>Other recorded statuses</b> · Contacted or qualified (' + current.contacted +
        ') · Not a fit or no response (' + current.closed + ')</p>' :
        '<p>No referrals were sent for requests created this month. Check service ZIP codes and notification settings.</p>') +
      (current.failed ? '<p><b>Delivery review</b> · ' + current.failed + ' had failures with no successful send. Check notification settings.</p>' : '') +
      (current.pending ? '<p><b>Intake team</b> · Check open records before contacting families again. Log any follow-up already completed.</p>' : '') +
      '<p class="note">Counts use unique requests created in each UTC month. Sent means a notification was sent. Delivery and contact are unconfirmed unless separately recorded. Statuses reflect current entries and can change.</p></section>';
  }

  function dashboardGuide(cms) {
    if (cms.status !== 'ok' || !(cms.priorities.length || cms.strengths.length)) return '';
    return '<div class="dashboard-guide"><div><strong>What do these scores mean for your team?</strong>' +
      '<p>Log in to see why each finding matters, where to start and how to check progress for your location.</p></div>' +
      '<a href="https://www.besthospice.com/provider-dashboard.html?next=quality">Log in for insights <span aria-hidden="true">→</span></a>' +
      '<small>BestHospice.com/provider-dashboard.html · Market Intelligence / Quality</small></div>';
  }

  function agenda(cms) {
    if (cms.status !== 'ok') {
      const message = { unsupported:'The CMS scorecard is available for hospice listings only.', disabled:'CMS reporting is disabled.', unpublished:'CMS has no published measures available for this certification.',
        unavailable:'A verified hospice certification and service area are required for comparisons. Check the listing with provider support.' };
      return '<h2>CMS quality</h2><p>' + message[cms.status] + '</p>';
    }
    const byCode = code => cms.measures.find(m => m.code === code);
    const actions = cms.priorities.map(byCode).map((m,i) => {
      const [owner,step] = plans[m.code] || ['Quality lead','Review the measure definition and supporting records before choosing a change.'];
      return '<article><span class="index">0' + (i+1) + '</span><div><h3>' + escape(m.label) + '</h3>' +
        '<div class="comparison">' + score(m,m.value) + ' vs ' + score(m,m.peer.median) + ' · ' + gap(m) + ' · Rank ' + rank(m) +
        '</div><p><b>' + owner + '</b> · ' + step + '</p></div></article>';
    }).join('');
    const strong = byCode(cms.strengths[0]);
    const empty = cms.measures.some(m=>m.peer) ? 'No unfavorable differences from the median among comparable measures.' :
      'No measure has enough published peer results for a local comparison.';
    return '<section><h2>Priorities for the next 30 days</h2><p class="note">Based on the latest available CMS data (' +
      escape(cms.release) + '). Review the evidence with your team before changing a process.</p>' +
      (actions || '<p>' + empty + '</p>') +
      (strong ? '<aside><b>Strength to protect</b> · ' + escape(strong.label) + ' scored ' + score(strong,strong.value) +
        ' against a median of ' + score(strong,strong.peer.median) + '. Ask the team which practices to preserve.</aside>' : '') + '</section>';
  }

  function changeText(m) {
    const c = m.change;
    if (c.kind === 'repeated') return 'Same period and value';
    if (c.kind === 'revised') return 'Same period, revised from ' + score(m,c.previous.value);
    if (c.kind === 'different') return 'Periods differ in scope';
    if (c.kind !== 'newer') return 'No comparable baseline';
    return 'Newer period · ' + score(m,c.previous.value) + ' to ' + score(m,m.value) + '<small>Prior ' + period(c.previous) + '</small>';
  }

  function scorecard(cms, head) {
    if (cms.status !== 'ok') return '';
    const rows = cms.measures.map(m => '<tr><th scope="row">' + escape(m.label) + '<small>' + period(m.period) +
      ' · ' + (m.lower ? 'Lower' : 'Higher') + ' is better</small></th><td data-label="Score">' + score(m,m.value) +
      '</td><td data-label="Median">' + (m.peer ? score(m,m.peer.median) : 'Withheld') +
      '</td><td data-label="Rank">' + rank(m) + '</td><td data-label="Change"><div>' + changeText(m) + '</div></td></tr>').join('');
    const fresh = cms.measures.filter(m=>m.change.kind === 'newer').length;
    return '<section class="sheet" id="scorecard">' + head + '<h2 class="title">CMS quality scorecard</h2><p>' +
      (cms.ccn ? escape(cms.facility) + ' · CCN ' + escape(cms.ccn) + '<br>' : '') +
      'Latest CMS archive ' + escape(cms.release) + (cms.priorRelease ? ' · Prior archive ' + escape(cms.priorRelease) : ' · No earlier release available') +
      '</p><aside><b>' + fresh + ' of ' + cms.measures.length + '</b> published measures have a newer comparable period. ' +
      'CMS scores reflect the latest available data, regardless of referral month. Locations sharing a certification share its scores.</aside>' +
      '<table><thead><tr><th>Measure and period</th><th>Score</th><th>Median</th><th>Rank</th><th>Since prior release</th></tr></thead><tbody>' +
      rows + '</tbody></table><p class="note">Best Hospice ranks each measure among Medicare-certified hospices sharing at least one CMS service ZIP. Rank includes your hospice. Ties share a rank. Medians exclude your hospice. Comparisons require at least ' +
      cms.minimum + ' peers with published values. We prioritize gaps by the share of peers ahead. Each rank describes one measure. CMS does not issue these local ranks.</p>' +
      '<p class="note">Reporting windows may overlap. ' + (cms.omitted ? cms.omitted + ' unpublished or suppressed measures excluded. ' : '') +
      'Source · CMS hospice quality data available to Best Hospice.</p></section>';
  }

  function render(data) {
    const head = '<header><img src="/BestHospiceandHomeHealthNew.png" alt="Best Hospice and Home Health" width="156" style="display:block;max-width:100%;height:auto"><span>' +
      (sample ? 'Fictional sample' : 'Provider report') + '</span></header>';
    report.innerHTML = '<section class="sheet">' + head + '<div class="kicker">Monthly executive report · ' +
      calendar(data.month) + '</div><h1>' + escape(data.location) + '</h1><p class="meta">' +
      escape(data.address) + ' · Prepared ' + day(data.generated) + '</p>' + activitySection(data) +
      agenda(data.cms) + dashboardGuide(data.cms) + '</section>' + scorecard(data.cms,head +
      '<div class="kicker">' + escape(data.location) + ' · Prepared ' + day(data.generated) + '</div>');
    month.replaceChildren(...data.months.map(m=>new Option(calendar(m),m,false,m===data.month)));
    el('month-control').hidden = sample;
    message.hidden = true;
    el('download').disabled = el('print').disabled = false;
    if (location.hash === '#scorecard') el('scorecard')?.scrollIntoView();
  }

  async function load(selected) {
    month.disabled = el('download').disabled = el('print').disabled = true;
    report.replaceChildren();
    message.hidden = false;
    message.textContent = 'Preparing report…';
    try {
      if (sample) {
        el('back').href = 'provider.html';
        el('back').textContent = '← Partner membership';
        render(example());
        return;
      }
      const token = localStorage.getItem('provider_jwt');
      const response = token && await fetch('/api/provider/executive-report' + (selected ? '?month=' + encodeURIComponent(selected) : ''),
        { headers: { Authorization:'Bearer ' + token }, cache:'no-store' });
      if (!response || response.status === 401) {
        if (localStorage.getItem('provider_jwt') === token) localStorage.removeItem('provider_jwt');
        el('back').href = 'provider-dashboard.html?next=report';
        el('back').textContent = 'Sign in';
        message.textContent = 'Please sign in to open the report for your selected location.';
        return;
      }
      if (!response.ok) throw new Error();
      render(await response.json());
    } catch {
      message.textContent = 'Could not load the report. Refresh to try again.';
    } finally {
      month.disabled = false;
    }
  }
  month.addEventListener('change', () => load(month.value));
  el('print').onclick = () => window.print();
  el('download').onclick = () => {
    // Static offline copy. No tokens, scripts, API requests or external assets.
    try {
      const css = Array.from(el('report-style').sheet.cssRules, r=>r.cssText).join('\n');
      const offline = report.cloneNode(true);
      offline.querySelectorAll('header img').forEach(img => {
        const name = document.createElement('strong');
        name.textContent = img.alt;
        img.replaceWith(name);
      });
      const html = '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Monthly executive report</title><style>' +
        css + '</style><body>' + offline.outerHTML + '</body></html>';
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([html],{type:'text/html;charset=utf-8'}));
      a.download = 'best-hospice-' + (sample?'sample-':'') + month.value + '.html';
      a.click();
      setTimeout(()=>URL.revokeObjectURL(a.href), 60000);
    } catch {
      message.hidden = false;
      message.textContent = 'Download unavailable. Use Print / Save PDF to save a copy.';
    }
  };
  window.addEventListener('pageshow', e => { if (e.persisted && !sample) location.reload(); });
  load();
})();
