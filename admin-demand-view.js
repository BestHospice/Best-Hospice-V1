'use strict';
(() => {
  const types = {hospice:'Hospice', home:'Home care', palliative:'Palliative care', unspecified:'Unspecified'};
  const categories = {
    gap:'No participating location appears to cover the requested care today. Check live coverage before recruiting.',
    review:'A location may cover this request now, or the ZIP needs verification. Check coverage before recruiting.',
    later:'The same contact and ZIP later appeared on a lead with a sent notification or recorded admission. It may concern different care. These are excluded from outreach priorities.'
  };
  const ages = {
    immediate:'Immediate outreach', confirm:'Confirm need', historical:'Historical demand'
  };
  const ageCounts = () => ({immediate:0,confirm:0,historical:0});
  const careSummary = segments => Object.entries(types)
    .map(([key,label])=>[label,total(segments.filter(s=>s.type===key),'total')])
    .filter(([,n])=>n).map(([label,n])=>label+' '+n).join(' · ');
  const date = new Intl.DateTimeFormat('en-US',{month:'short',day:'numeric',year:'numeric',timeZone:'America/New_York'});
  const number = n => n.toLocaleString('en-US');
  const label = r => r.city ? r.city+', '+r.state : 'Check ZIP';
  const contacts = n => number(n)+(n===1?' contact':' contacts');
  const total = (items,key) => items.reduce((n,i)=>n+i[key],0);
  function rank(areas,{service='all',state='',query='',tab='gap',age='all'}={}) {
    const rows = [], counts={gap:0,review:0,later:0};
    const ageTotals = ageCounts();
    const search = query.trim().toLowerCase();
    for (const area of areas) {
      if (state && area.state!==state) continue;
      if (search && !(area.zip+' '+label(area)).toLowerCase().includes(search)) continue;
      const parts = area.segments.filter(s=>service==='all'||s.type===service);
      for (const s of parts) counts[s.status]+=s.total;
      const matching = parts.filter(s=>s.status===tab);
      for (const s of matching) ageTotals[s.ageBand]+=s.total;
      const segments = matching.filter(s=>age==='all'||s.ageBand===age);
      if (!segments.length) continue;
      const row = {...area,segments,latest:Math.max(...segments.map(s=>s.latest)),byAge:ageCounts()};
      for (const s of segments) row.byAge[s.ageBand]+=s.total;
      for (const key of ['total','recent','urgent','paid','organic','other']) row[key]=total(segments,key);
      rows.push(row);
    }
    rows.sort((a,b)=>b.byAge.immediate-a.byAge.immediate || b.byAge.confirm-a.byAge.confirm || b.recent-a.recent || b.total-a.total || b.latest-a.latest || a.zip.localeCompare(b.zip));
    return {rows,counts,ageTotals};
  }
  function mount(root) {
    const get = name=>root.querySelector('[data-'+name+']');
    const node = (tag,text,cls) => {
      const el=document.createElement(tag);
      if (text!=null) el.textContent=text;
      if (cls) el.className=cls;
      return el;
    };
    const tabs = [...root.querySelectorAll('[data-tab]')];
    const service = get('service'), query = get('query'), state = get('state'), days = get('days');
    const filtersPanel = root.querySelector('.ud-filters');
    filtersPanel.open = window.innerWidth>900;
    function describeFilters() {
      const text = [days.value+' days', service.selectedOptions[0]?.textContent, state.value, query.value.trim()];
      get('filter-label').textContent=text.filter(Boolean).join(' · ');
    }
    let data,tab='gap',age='all',limit=10,loading;
    const filters = [...root.querySelectorAll('[data-age]')];
    function action(text, path, row, renderResult) {
      const box=node('div',null,'ud-action');
      const button=node('button',text,'ud-btn');
      button.type='button';
      const result=node('div');
      result.setAttribute('role','status');
      button.addEventListener('click',async()=>{
        button.disabled=true;
        result.textContent='Checking '+row.zip+'…';
        try {
          const res=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',
            body:JSON.stringify({zip:row.zip,...(path.includes('coverage-preview')?{locations:true}:{})}),
            headers:{'content-type':'application/json'},signal:AbortSignal.timeout(18000)});
          if (!res.ok) throw Error();
          const body=await res.json();
          result.replaceChildren();
          renderResult(body,result);
        } catch {result.textContent='This lookup is unavailable. Please try again.';}
        finally {button.disabled=false;}
      });
      box.append(button,result);
      return box;
    }
    function details(row) {
      const body=node('div',null,'ud-detail');
      body.append(node('p','Care requested · '+careSummary(row.segments)),
        node('p','First visit · Paid '+row.paid+'  /  Organic search '+row.organic+'  /  Other or unknown '+row.other));
      if (row.urgent && tab!=='later') body.append(node('p',row.urgent+' marked urgent in the last 7 days. Check individual follow-up in Needs attention.','ud-urgent'));
      if (!row.counts) body.append(node('p','No local ZIP reference available. Verify the location manually.'));
      else body.append(node('p','Estimated current coverage · '+row.counts.hospice+' hospice, '+row.counts.palliative+' palliative care, '+row.counts.home+' home care.'));
      const actions = node('div',null,'ud-actions');
      actions.append(action('Check live coverage','/api/search/coverage-preview',row,(res,output)=>{
        if (!Array.isArray(res.locations) || res.locations.length!==res.total) throw Error();
        output.append(node('p',res.total+' participating location'+(res.total===1?'':'s')+' across all care types. Verify availability directly.'));
        const list=node('ul');
        for(const p of res.locations) list.append(node('li',p.name+' · '+(types[String(p.careType).replace(/-care$/,'')]||'Other')));
        if (list.children.length) output.append(list);
      }));
      if (row.segments.some(s=>s.type==='hospice'||s.type==='unspecified')) {
        actions.append(action('Find CMS hospices','/api/public/hospice-comparison',row,(res,output)=>{
          output.append(node('p',res.offices.length+' CMS hospice records for this ZIP as of '+res.release+'. Check service area and participation before contacting an office.'));
          const list=node('ul');
          for (const office of res.offices) list.append(node('li',office.name+' · '+office.city+', '+office.state+' · CCN '+office.ccn));
          if (list.children.length) output.append(list);
        }));
      }
      body.append(actions);
      return body;
    }
    function render() {
      describeFilters();
      if (!data) return;
      const {rows,counts,ageTotals}=rank(data.areas,{tab,age,service:service.value,state:state.value,query:query.value});
      for (const t of tabs) {
        t.setAttribute('aria-pressed',String(tab===t.dataset.tab));
        t.querySelector('span').textContent=number(counts[t.dataset.tab]);
      }
      get('explainer').textContent=categories[tab];
      get('attention').parentElement.hidden=tab==='later'||!rows.some(r=>r.byAge.immediate||r.byAge.confirm);
      for (const button of filters) {
        const band=button.dataset.age;
        if (band!=='all') button.querySelector('small').textContent=tab==='later'
          ? {immediate:'Recent',confirm:'Earlier requests',historical:'Historical'}[band] : ages[band];
        button.setAttribute('aria-pressed',String(band===age));
        button.querySelector('strong').textContent=number(band==='all'?counts[tab]:ageTotals[band]);
      }
      get('stats').textContent=contacts(total(rows,'total'))+' across '+number(rows.length)+
        (rows.length===1?' ZIP':' ZIPs')+' · '+total(rows,'recent')+' in 30 days · '+total(rows,'urgent')+' marked urgent in 7 days';
      const best=rows[0], feature=get('feature');
      feature.hidden=!best || tab!=='gap';
      feature.replaceChildren();
      if (!feature.hidden) {
        const {immediate,confirm}=best.byAge;
        const band=immediate?'immediate':confirm?'confirm':'historical';
        feature.dataset.priority=band;
        const next={
          immediate: contacts(immediate)+' requested care 0–3 days ago. Review earlier outreach and prioritize open requests.',
          confirm: contacts(confirm)+' requested care 4–7 days ago. Check whether help is still needed before approaching providers.',
          historical: 'Use these ZIPs to recruit providers for future requests. These older requests do not establish a current need.'
        };
        feature.append(node('small',ages[band]),
          node('strong',band==='historical'?'Provider recruitment only':best.zip+' · '+label(best)),
          node('p',next[band]));
      }
      get('title').textContent=tab==='gap'?(best&&!best.byAge.immediate&&!best.byAge.confirm?'Historical ZIPs':'Outreach priorities'):tab==='review'?'Coverage to verify':'Possible later matches';
      get('count').textContent=number(Math.min(limit,rows.length))+' of '+number(rows.length)+' ZIPs';
      const list=get('list');
      list.replaceChildren();
      if (!best) list.append(node('p',data.totals.submissions?'No ZIPs match these filters. Try a different category or a longer period.':'No unmatched requests were saved in this period.','ud-empty'));
      const maxVolume=rows.reduce((max,row)=>Math.max(max,row.total),1);
      rows.slice(0,limit).forEach((row,i)=>{
        const item=node('details',null,'ud-row');
        const summary=node('summary');
        const place=node('div',null,'ud-place');
        place.append(node('strong',row.zip+' · '+label(row)),node('span',careSummary(row.segments)));
        const badges=node('div',null,'age-badges');
        for(const [band,n] of Object.entries(row.byAge)) {
          if(n) badges.append(node('span',n+' · '+(tab==='later'?{immediate:'0–3 days',confirm:'4–7 days',historical:'8+ days'}[band]:ages[band]),'request-age age-'+band));
        }
        place.append(badges);
        const volume=node('div',null,'ud-volume');
        const bar=node('div',null,'ud-track');
        const fill=node('div');
        fill.style.width=(100*row.total/maxVolume)+'%';
        bar.append(fill);
        volume.append(node('strong',contacts(row.total)),bar);
        const recency=node('div',null,'ud-recency');
        recency.append(node('strong',row.recent+' in 30 days'),node('span','Latest '+date.format(row.latest)));
        summary.append(node('span',String(i+1),'ud-index'),place,volume,recency,node('span','+','ud-expand'));
        item.append(summary,details(row));
        list.append(item);
      });
      get('more').hidden=rows.length<=limit;
      const t=data.totals;
      get('removed').textContent='Across all filters for this period, '+number(t.submissions)+' submissions were reviewed. We removed '+number(t.tests)+' known tests, '+number(t.invalid)+' unusable or placeholder entries, '+number(t.repeats)+' repeats and '+number(t.flagged)+' contacts linked to a later bad lead. Contact details are screened for format only.';
    }
    async function load() {
      describeFilters();
      loading?.abort();
      const controller = new AbortController();
      loading=controller;
      const timer=setTimeout(()=>controller.abort(),25000);
      data=null; limit=10;
      get('content').hidden=true;
      get('refresh').disabled=true;
      get('status').textContent='Checking unmatched requests…';
      try {
        const response=await fetch('/api/admin/main/unserved-demand?days='+days.value,{credentials:'same-origin',cache:'no-store',signal:controller.signal});
        if (!response.ok) throw Error(response.status===401?'auth':'load');
        const next=await response.json();
        if (controller!==loading) return;
        if (next.areas.some(a=>a.segments.some(s=>!Object.hasOwn(ages,s.ageBand)))) throw Error('Missing request ages');
        const chosen=state.value;
        state.replaceChildren(new Option('All states',''));
        for (const st of [...new Set(next.areas.map(a=>a.state).filter(Boolean))].sort()) state.add(new Option(st,st));
        if ([...state.options].some(o=>o.value===chosen)) state.value=chosen;
        data=next;
        render();
        get('status').textContent='Updated '+new Date(data.asOf).toLocaleString('en-US',{timeZone:'America/New_York',dateStyle:'medium',timeStyle:'short'})+' ET';
        get('content').hidden=false;
      } catch (err) {
        if (controller===loading) get('status').textContent=err.message==='auth'?'Sign in again to view this report.':'Unable to load the report. Please refresh.';
      } finally {
        clearTimeout(timer);
        if (controller===loading) get('refresh').disabled=false;
      }
    }
    days.addEventListener('change',load);
    get('refresh').addEventListener('click',load);
    get('attention').addEventListener('click',()=>window.__openUnmatched(age==='all'?'unmatched':age));
    for (const button of filters) button.addEventListener('click',()=>{
      age=button.dataset.age;limit=10;render();
    });
    get('more').addEventListener('click',()=>{limit+=10;render();});
    for (const t of tabs) t.addEventListener('click',()=>{tab=t.dataset.tab;age='all';limit=10;render();});
    for (const field of [service,state,query]) field.addEventListener(field===query?'input':'change',()=>{limit=10;render();});
    return load();
  }
  if (typeof module!=='undefined') module.exports = {rank,mount};
  else window.AdminDemand = {mount};
})();
