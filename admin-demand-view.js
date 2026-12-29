'use strict';
(() => {
  const types = {hospice:'Hospice', home:'Home care', palliative:'Palliative care', unspecified:'Unspecified'};
  const categories = {
    gap:'No participating location appears to cover the requested care today. Check the top ZIPs before starting outreach.',
    review:'A location may cover this request now, or the ZIP needs verification. Check coverage before recruiting.',
    later:'The same contact and ZIP later appeared on a lead with a sent notification or recorded admission. It may concern different care. These are excluded from outreach priorities.'
  };
  const date = new Intl.DateTimeFormat('en-US',{month:'short',day:'numeric',year:'numeric',timeZone:'America/New_York'});
  const number = n => n.toLocaleString('en-US');
  const label = r => r.city ? r.city+', '+r.state : 'Check ZIP';
  const contacts = n => number(n)+(n===1?' contact':' contacts');
  const total = (items,key) => items.reduce((n,i)=>n+i[key],0);
  function rank(areas,{service='all',state='',query='',tab='gap'}={}) {
    const rows = [], counts={gap:0,review:0,later:0};
    const search = query.trim().toLowerCase();
    for (const area of areas) {
      if (state && area.state!==state) continue;
      if (search && !(area.zip+' '+label(area)).toLowerCase().includes(search)) continue;
      const parts = area.segments.filter(s=>service==='all'||s.type===service);
      for (const s of parts) counts[s.status]+=s.total;
      const segments = parts.filter(s=>s.status===tab).sort((a,b)=>b.recent-a.recent || b.total-a.total || a.type.localeCompare(b.type));
      if (!segments.length) continue;
      const row = {...area,segments,latest:Math.max(...segments.map(s=>s.latest))};
      for (const key of ['total','recent','urgent','paid','organic','other']) row[key]=total(segments,key);
      rows.push(row);
    }
    rows.sort((a,b)=>b.recent-a.recent || b.total-a.total || b.latest-a.latest || a.zip.localeCompare(b.zip));
    return {rows,counts};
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
    let data,tab='gap',limit=10,loading;
    const metrics = (name,value) => {
      const card=node('div',null,'ud-stat');
      card.append(node('span',name),node('strong',number(value)));
      return card;
    };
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
      body.append(node('p','Care requested · '+row.segments.map(s=>types[s.type]+' '+s.total).join('  /  ')),
        node('p','First visit · Paid '+row.paid+'  /  Organic search '+row.organic+'  /  Other or unknown '+row.other));
      if (row.urgent) body.append(node('p',row.urgent+' marked urgent in the last 7 days. Check individual follow-up in Needs attention.','ud-urgent'));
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
      if (!data) return;
      const {rows,counts}=rank(data.areas,{tab,service:service.value,state:state.value,query:query.value});
      for (const t of tabs) {
        t.setAttribute('aria-pressed',String(tab===t.dataset.tab));
        t.querySelector('span').textContent=number(counts[t.dataset.tab]);
      }
      get('explainer').textContent=categories[tab];
      get('stats').replaceChildren(metrics('Distinct contacts by ZIP',total(rows,'total')),metrics('ZIP codes',rows.length),
        metrics('Contacts in 30 days',total(rows,'recent')),metrics('Urgent in 7 days',total(rows,'urgent')));
      const best=rows[0], feature=get('feature');
      feature.hidden=!best || tab!=='gap';
      feature.replaceChildren();
      if (!feature.hidden) {
        const top=best.segments[0];
        const next=top.type==='unspecified'?'Confirm care type before choosing a provider.':
          'Check '+types[top.type].toLowerCase()+' coverage first.';
        feature.append(node('small',best.recent?'First area to research':'Historical demand only'),
          node('strong',best.zip+' · '+label(best)),
          node('p',contacts(best.recent)+' in the last 30 days'+(data.days===30?'. ':', '+contacts(best.total)+' in this period. ')+next));
      }
      get('title').textContent=tab==='gap'?'Outreach priorities':tab==='review'?'Coverage to verify':'Possible later matches';
      get('count').textContent=number(Math.min(limit,rows.length))+' of '+number(rows.length)+' ZIPs';
      const list=get('list');
      list.replaceChildren();
      if (!best) list.append(node('p',data.totals.submissions?'No ZIPs match these filters. Try a different category or a longer period.':'No unmatched requests were saved in this period.','ud-empty'));
      const maxVolume=rows.reduce((max,row)=>Math.max(max,row.total),1);
      rows.slice(0,limit).forEach((row,i)=>{
        const item=node('details',null,'ud-row');
        const summary=node('summary');
        const place=node('div',null,'ud-place');
        place.append(node('strong',row.zip+' · '+label(row)),node('span',row.segments.map(s=>types[s.type]+' '+s.total).join(' · ')));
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
    get('attention').addEventListener('click',()=>window.__adminOpenPanel('Needs attention'));
    get('more').addEventListener('click',()=>{limit+=10;render();});
    for (const t of tabs) t.addEventListener('click',()=>{tab=t.dataset.tab;limit=10;render();});
    for (const field of [service,state,query]) field.addEventListener(field===query?'input':'change',()=>{limit=10;render();});
    return load();
  }
  if (typeof module!=='undefined') module.exports = {rank,mount};
  else window.AdminDemand = {mount};
})();
