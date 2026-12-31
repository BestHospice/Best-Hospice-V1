(() => {
  'use strict';
  const el=id=>document.getElementById(id);
  const qs=new URLSearchParams(location.search);
  const sample=qs.get('sample')==='1';
  const token=sample ? null : localStorage.getItem('provider_jwt');
  const esc=v=>String(v??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
  const date=d=>new Date(d).toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric',timeZone:'UTC'});
  const offset=n=>{
    const d=new Date();
    return new Date(Date.UTC(d.getFullYear(),d.getMonth(),d.getDate()+n)).toISOString().slice(0,10);
  };
  const fmt=(x,u)=>Number(x.toFixed(2))+(u==='%'?'%':' '+esc(u));
  const names={planned:'Planned',in_progress:'In progress',completed:'Completed'};
  const results={measured:'Test measured',no_change:'No change indicated',inconclusive:'Insufficient evidence'};
  const deliveries={not_requested:'No email requested',unconfirmed:'Email status unknown. Check with the employee before taking further action.',
    rejected:'Mail service rejected the email. Share the task internally.',accepted:'Mail service accepted the email. Inbox delivery is unconfirmed.',sample:'Preview only. No email sent.'};
  let data,selected=qs.get('measure'),historyData,loading=false;
  const announce=msg=>{el('alert').textContent=msg; if(msg) el('alert').focus();};
  const pick=(choices,current)=>Object.entries(choices).map(([key,val])=>'<option value="'+esc(key)+'" '+(key===current?'selected':'')+'>'+esc(val)+'</option>').join('');
  async function api(path='',body) {
    if(sample) return simulate(path,body);
    const logout=()=>location.replace('provider-dashboard.html');
    if(!token || localStorage.getItem('provider_jwt')!==token) {logout();throw Error('Please sign in.');}
    const r=await fetch('/api/provider/quality-work'+path,{cache:'no-store',method:body?'POST':'GET',
      headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
      body:body?JSON.stringify({...body,location:data.location}):undefined});
    if(r.status===401) logout();
    const value=await r.json();
    if(!r.ok) throw Error(value.error||'Review unavailable.');
    if(localStorage.getItem('provider_jwt')!==token || (data && value.location && value.location!==data.location))
      throw Error('Location changed. Refresh to continue.');
    return value;
  }
  const planFor=code=>data.plans.find(p=>p.code===code);
  const active=code=>data.tasks.filter(t=>t.code===code&&t.status!=='completed');
  const metrics=p=>'<div class="stats"><div><strong>'+fmt(p.value,p.unit)+'</strong>CMS score</div><div><strong>'+
    fmt(p.median,p.unit)+'</strong>Local median</div><div><strong>'+p.count+'</strong>Peers</div></div>';
  const timeframe=p=>p.taskKey==='components'?'Compare distinct published periods only when new figures are available.':
    'If you test a change, compare the 30 days before it with the next 30 days.';
  const originalVisitTask=p=>p.code==='H_011_01_OBSERVED'&&(p.taskKey||'base')==='base'&&!p.source&&
    p.numerator==='Wanted visits completed'&&p.denominator==='planned visits still wanted';
  function instructions(p){
    if(originalVisitTask(p))return '<div class="task-instructions"><p>Open the visit calendar for the last ten eligible stays, or fewer if available. Use only the final three days of each stay.</p>'+
      '<p><strong>Of the visits still wanted and needed, how many took place?</strong></p>'+
      '<p class="sub">Skip declined visits. Check missing notes with the team before counting a visit as missed.</p>'+
      '<details><summary>Original instructions</summary>'+esc(p.check)+' '+esc(p.definition)+'</details></div>';
    return '<div class="task-instructions">'+(p.source?
      '<p>'+esc(p.source)+'</p><p><strong>'+esc(p.question)+'</strong></p>':
      '<p>'+esc(p.check)+'</p>')+
      '<p class="sub">'+esc(p.definition)+'</p></div>';
  }
  const steps=p=>instructions(p)+'<p><strong>Bring back</strong> · '+esc(p.numerator)+' out of '+esc(p.denominator)+'.</p>'+
    '<p><strong>Next step</strong> · '+esc(p.trial)+'</p><p class="sub">'+timeframe(p)+' A small sample helps your team ask better questions. It does not predict a CMS score.</p>';
  const tag=s=>'<span class="tag '+(s==='Investigate'?'warm':'')+'">'+esc(s)+'</span>';
  function reviews(){
    const root=el('reviews');
    if(!data.plans.length) {
      root.innerHTML='<article><h2>No eligible comparisons yet</h2><p>Each review needs a verified CMS certification, a published score and at least five overlapping peers with results for the same period.</p>'+
        (data.testOffice?'<a href="provider-actions.html?sample=1">Practice assigning a fictional task without sending email</a>':'')+'</article>';return;
    }
    const p=planFor(selected)||data.plans[0];
    if(selected && !planFor(selected)){
      selected=null;
      announce('That measure has no eligible comparison for this office. Check the location and choose another review.');
    }
    const options=window.qualityGuides.options(p.code);
    const activeTasks=active(p.code);
    const suggested=options.find(o=>o.key===p.recommendation?.key);
    const manual=options.filter(o=>o!==suggested&&!activeTasks.some(t=>(t.snapshot.taskKey||'base')===o.key));
    const optionButton=o=>'<button class="task-choice" data-choice="'+options.indexOf(o)+'" '+(o===suggested?'id="create"':'')+'><span>'+esc(o.title)+
      '<small>'+esc(o.owner)+'</small></span><span class="task-link">Review →</span></button>';
    root.innerHTML='<div class="grid"><div class="choices">'+data.plans.map(v=>
      '<button data-code="'+esc(v.code)+'" aria-pressed="'+(v===p)+'">'+esc(v.label)+'<small>'+
      (active(v.code).length?active(v.code).length+' open':v.recommendation?'Suggested check':esc(v.kind))+' · '+fmt(v.value,v.unit)+' vs '+fmt(v.median,v.unit)+'</small></button>').join('')+
      '</div><label class="mobile">Choose a measure<select id="measure">'+pick(Object.fromEntries(data.plans.map(v=>[v.code,(v.recommendation?'Suggested · ':'')+v.label])),p.code)+'</select></label>'+
      '<article class="card"><div class="row">'+tag(p.kind)+'</div><h2>'+esc(p.label)+'</h2>'+
      metrics(p)+'<p class="sub">'+date(p.period.start)+' to '+date(p.period.end)+' · CCN '+esc(p.ccn)+'</p>'+
      (p.shared?'<p class="notice">These CMS scores cover multiple offices. Use this office’s records to check whether the pattern applies here.</p>':'')+
      (suggested?'<h3 class="suggestions">Suggested for '+esc([data.name,data.city].filter(Boolean).join(' · '))+'</h3>'+
        '<p class="sub">'+esc(p.recommendation.reason)+' Check local records before changing anything.</p>'+
        '<div class="task-menu">'+optionButton(suggested)+'</div>':
        '<p class="notice">'+esc(p.hold||'No new task suggested for this office.')+'</p>')+
      activeTasks.map(t=>'<button class="task-choice" data-open="'+esc(t.id)+'"><span>'+esc(t.snapshot.title||t.snapshot.label)+'<small>Open · Due '+date(t.due)+'</small></span><span class="task-link">Update →</span></button>').join('')+
      '<details><summary>How to interpret this comparison</summary>'+esc(p.evidence)+'<p>'+esc(p.note)+'</p><p>'+esc(p.why)+'</p>'+
      '<p>We suggest up to three checks, ranked by the share of peers with better results. A gap must also appear in a smaller group sharing more ZIP codes. Open reviews and periods already reviewed here are skipped.</p></details>'+
      '<details id="manual"><summary>Choose a different check or write your own</summary><p class="sub">Optional checks for this measure. Choose one only if it fits your office.</p>'+
      '<div class="task-menu">'+manual.map(optionButton).join('')+'</div><button id="custom">Write your own task</button></details>'+
      '</article></div>';
    root.querySelectorAll('[data-code]').forEach(b=>b.onclick=()=>{selected=b.dataset.code;reviews();});
    el('measure').onchange=e=>{selected=e.target.value;reviews();};
    root.querySelectorAll('[data-choice]').forEach(b=>b.onclick=()=>{
      const taskKey=options[b.dataset.choice].key;
      const open=activeTasks.find(t=>(t.snapshot.taskKey||'base')===taskKey);
      if(open) edit(open);
      else assign(window.qualityGuides.select(p,{taskKey}),taskKey);
    });
    root.querySelectorAll('[data-open]').forEach(b=>b.onclick=()=>edit(activeTasks.find(t=>t.id===b.dataset.open)));
    el('custom').onclick=()=>assign(p,'custom');
  }
  function modal(title,html){
    el('dialogTitle').textContent=title; el('form').innerHTML=html;el('error').textContent='';
    if(!el('dialog').open) el('dialog').showModal();
    el('dialog').scrollTop=0;
  }
  el('close').onclick=()=>el('dialog').close();
  let saving=false;
  el('dialog').oncancel=e=>{if(saving)e.preventDefault();};
  async function save(path,body) {
    if(saving) return;
    saving=true;
    el('dialog').querySelectorAll('button,input,select').forEach(n=>n.disabled=true);
    try {
      const result=await api(path,body);
      el('dialog').close();
      window.history.replaceState(null,'','#tasks');
      await load(result.delivery?'Task created. '+deliveries[result.delivery]:'Progress saved.');
    } catch(e) {
      el('dialog').close();
      announce(e.message+' Refresh and check the task list before trying again.');
    } finally {el('close').disabled=false;saving=false;}
  }
  function assign(p,key,values={}) {
    const custom=key==='custom', fields=values.custom||{};
    const input=(id,label,example,min,required=true)=>'<label>'+label+'<input id="'+id+'" '+(required?'required ':'')+'minlength="'+min+'" maxlength="80" placeholder="'+example+'" value="'+esc(fields[id])+'"></label>';
    const formContent=custom?
      '<p class="notice">Describe the work only. Do not enter patient names, dates of birth, record numbers, links or contact details.</p>'+
      input('title','Task title','Check weekend coverage',4)+
      '<label>What should the employee check and bring back?<textarea required minlength="12" maxlength="450" rows="4" id="check" placeholder="Review the last ten weekend schedules. Count how many had a named backup and bring the total to the team meeting.">'+esc(fields.check)+'</textarea></label>'+
      '<details id="countFields" '+(fields.numerator?'open':'')+'><summary>Choose what to count (optional)</summary>'+
      '<p class="sub">Leave both blank to track items reviewed out of items selected.</p>'+
      input('numerator','Count','Schedules with a named backup',3,false)+input('denominator','Out of','weekend schedules checked',3,false)+'</details>':
      '<h3>'+esc(p.title)+'</h3>'+(p.reason?'<p>'+esc(p.reason)+'</p>':'')+'<p class="sub">Suggested owner · '+esc(p.owner)+'</p>'+steps(p);
    modal(custom?'Write your own task':'Assign a task','<div class="eyebrow">'+esc(p.label)+'</div>'+
      '<form id="assign">'+formContent+
      '<label>Review due<input required type="date" min="'+offset(0)+'" max="'+offset(366)+'" id="due" value="'+esc(values.due||offset(30))+'"></label>'+
      (data.canSend?'<label>'+(data.testOffice?'Test login email (optional)':'Employee work email (optional)')+'<input type="email" id="recipient" maxlength="254" value="'+esc(values.recipient)+'" placeholder="colleague@example.org"></label>'+
      (data.testOffice?'<p class="notice">Use your own verified login or another verified login for this Hawaii office. Sending delivers a real email labeled [TEST]. Leave blank to save without emailing.</p>':
      '<p class="sub">Leave blank to keep this in the tracker. Email does not grant dashboard access. Only enter a colleague’s work address.</p>'):
      '<p class="notice">Email unavailable for this account. You can still save the task.</p>')+
      '<button>Preview task</button></form>');
    el('assign').onsubmit=async e=>{
      e.preventDefault();
      const btn=e.submitter||el('assign').querySelector('button');
      btn.disabled=true;
      const b={code:p.code,taskKey:key,due:el('due').value,recipient:el('recipient')?.value.trim()||''};
      const form=el('assign');
      try {
        if(custom){
          b.custom=Object.fromEntries(['title','check','numerator','denominator'].map(id=>[id,el(id).value.trim().replace(/\n/g,' ')]));
          if(!!b.custom.numerator!==!!b.custom.denominator){
            el('countFields').open=true;
            throw Error('Fill in both count labels or leave both blank.');
          }
          window.qualityGuides.select(p,b);
        }
        const x=await api('/preview',b);
        if(!form.isConnected||!el('dialog').open)return;
        modal(x.recipient?'Review email':'Review task','<p><b>'+(x.recipient?'To '+esc(x.recipient):'Tracker only')+'</b></p><p>'+esc(x.subject)+'</p>'+
          '<div class="mail">'+esc(x.text)+'</div><form id="confirm">'+
          (custom?'<label><input type="checkbox" id="noPrivate" required> I checked the task and it contains no patient information.</label>':'')+
          (x.recipient?'<label><input type="checkbox" id="employee" required> '+(data.testOffice?'I verified this address and authorize sending the test email.':'I checked this address and confirm this employee is authorized to receive the task.')+'</label>':'')+
          '<div class="row"><button type="button" class="light" id="edit">Edit</button><button>'+
          (x.recipient?(data.testOffice?'Generate task and send test email':'Generate task and send'):'Generate task')+'</button></div></form>');
        el('edit').onclick=()=>assign(p,key,b);
        el('confirm').onsubmit=evt=>{evt.preventDefault();save('/create',{...b,previewId:x.id,confirmEmployee:!!el('employee')?.checked,confirmNoPatientData:!!el('noPrivate')?.checked});};
      } catch(err){if(form.isConnected){el('error').textContent=err.message;btn.disabled=false;el('error').scrollIntoView({block:'nearest'});}}
    };
  }
  const rate=a=>a[0]+' / '+a[1]+' ('+Number((100*a[0]/a[1]).toFixed(1))+'%)';
  const counts=x=> (x?.before?'First check '+rate(x.before):'No counts recorded')+(x?.after?' · Follow-up '+rate(x.after):'')+(x?.result?' · '+results[x.result]:'');
  function edit(t) {
    const p=t.snapshot,x=t.progress.at(-1);
    // Display the total first while keeping the saved [numerator, denominator] order.
    const field=(id,label)=>'<fieldset><legend>'+label+'</legend><div class="row">'+[1,0].map(i=>{
      const name=originalVisitTask(p)?(i?'Planned visits still wanted':'Of those, visits completed'):(i?p.denominator:p.numerator);
      return '<label>'+esc(name.charAt(0).toUpperCase()+name.slice(1))+'<input type="number" inputmode="numeric" min="'+i+'" step="1" max="1000000" id="'+id+i+'" value="'+(x?.[id]?.[i]??'')+'"></label>';
    }).join('')+'</div><output id="'+id+'Summary" for="'+id+'1 '+id+'0"></output></fieldset>';
    modal('Update review','<div class="eyebrow">'+esc(p.owner)+'</div><h3>'+esc(p.title||p.label)+'</h3>'+instructions(p)+
      '<form id="progress">'+field('before','First check')+
      '<p class="sub">Use fewer if needed. If none qualify, leave both blank. No patient details.</p>'+
      '<div id="nextCheck" class="next-check" hidden></div>'+
      '<details id="repeat" '+(x?.after?'open':'')+'><summary>Add a follow-up check</summary><p class="sub">'+timeframe(p)+' Use the same rules each time.</p>'+field('after','Follow-up')+'</details>'+
      '<label>Status<select id="status">'+pick(t.status==='planned'?names:{in_progress:names.in_progress,completed:names.completed},t.status)+'</select></label>'+
      '<label id="outcome" hidden>Outcome<select id="result">'+pick({'':'Choose outcome',...results})+'</select></label><button>Save progress</button></form>');
    function showCounts(){
      let latest=null;
      for(const id of ['before','after']){
        const yes=el(id+0).valueAsNumber,total=el(id+1).valueAsNumber;
        const valid=Number.isSafeInteger(yes)&&Number.isSafeInteger(total)&&yes>=0&&total>0&&yes<=total;
        const visitCheck=p.code==='H_011_01_OBSERVED' && p.taskKey==='base' && p.source;
        el(id+'Summary').textContent=valid?yes+' of '+total+' ('+Number((yes/total*100).toFixed(1))+'%)'+(visitCheck?' · '+(total-yes)+' unconfirmed':''):
          yes>total?'Check the totals. The second number cannot exceed the first.':'';
        if(valid)latest=[yes,total];
      }
      const next=el('nextCheck');
      next.hidden=!latest;
      if(latest){
        const all=latest[0]===latest[1];
        next.textContent=all && (p.source||originalVisitTask(p)) && !['components','strengths'].includes(p.taskKey)?
          'Share one step that worked at your next huddle. This small sample cannot show how often it happens overall.':p.trial;
      }
    }
    el('progress').oninput=showCounts;
    showCounts();
    el('status').onchange=()=>{el('outcome').hidden=el('status').value!=='completed';el('result').required=!el('outcome').hidden;};
    el('result').onchange=()=>{if(el('result').value==='measured')el('repeat').open=true;};
    el('progress').onsubmit=e=>{
      e.preventDefault();
      function pair(id){
        const a=[el(id+0).value,el(id+1).value];
        if(!a[0]&&!a[1])return null;
        if(!a[0]||!a[1]||+a[0]>+a[1])throw Error('Enter both values and check that the count is no greater than the total.');
        return a.map(Number);
      }
      try {
        const before=pair('before'),after=pair('after');
        if(after&&!before) throw Error('Enter the first check before adding follow-up counts.');
        if(el('status').value==='completed'&&el('result').value==='measured'&&!after)throw Error('Enter both periods for a measured test.');
        save('/progress',{before,after,status:el('status').value,result:el('result').value,id:t.id,version:t.version});
      }catch(err){el('error').textContent=err.message;}
    };
  }
  function tasks(){
    const items=[...data.tasks].sort((a,b)=>Number(a.status==='completed')-Number(b.status==='completed')||a.due.localeCompare(b.due));
    el('tasks').innerHTML='<div class="row"><h2>Team tasks</h2><a href="#reviews">Choose a review</a></div>'+
      (items.map((t,i)=>'<article><div class="row">'+tag(names[t.status])+'<b>'+(t.status!=='completed'&&t.due<offset(0)?'Overdue · ':'Due ')+date(t.due)+'</b></div>'+
        '<div class="eyebrow">'+esc(t.snapshot.label)+'</div><h3>'+esc(t.snapshot.title||'Quality review')+'</h3><p>'+esc(t.recipient||t.snapshot.owner)+' · '+esc(deliveries[t.delivery])+'</p>'+
        '<p>'+counts(t.progress.at(-1))+'</p><details><summary>Assignment and history</summary><p>'+esc(t.snapshot.evidence)+'</p>'+
        '<p>'+esc(t.snapshot.note)+'</p>'+steps(t.snapshot)+'<p>Created '+date(t.createdAt)+'</p>'+
        t.progress.map(x=>'<p>'+date(x.at)+' · '+names[x.status]+' · '+counts(x)+'</p>').join('')+'</details>'+
        (t.status!=='completed'?'<button data-edit="'+i+'">Update review</button>':'')+'</article>').join('')||
       '<article>Choose a measure in Reviews to create your first task.</article>');
    el('tasks').querySelectorAll('[data-edit]').forEach(b=>b.onclick=()=>edit(items[b.dataset.edit]));
  }
  function showHistory(h){
    const root=el('watch');
    if(!h.series.length){root.textContent='No published history is available for this certification.';return;}
    root.innerHTML='<h2>Competitors &amp; history</h2><p>Follow up to five hospices serving some of the same ZIP codes. Overlap alone cannot establish competition or market share.</p>'+
      (data.canWatch?'<details class="card" '+(!h.selected.length?'open':'')+'><summary>Choose comparison hospices ('+h.selected.length+' saved)</summary>'+
      '<form id="following"><div class="choices">'+h.choices.map(c=>'<label class="pick"><input name="peer" type="checkbox" value="'+esc(c.ccn)+'" '+
        (h.selected.some(x=>x.ccn===c.ccn)?'checked':'')+'> '+esc(c.name)+' · '+c.sharedZipCount+' shared ZIPs</label>').join('')+'</div>'+
      '<button>Save watchlist</button> <span role="alert" id="watchError"></span></form></details>':'')+
      '<label>Measure<select id="series">'+pick(Object.fromEntries(h.series.map(s=>[s.code,s.label])),selected)+'</select></label>'+
      '<p class="sub">Up to six CMS archives through '+esc(h.archive)+'. Suppressed and missing scores are omitted. Reporting periods may overlap. A revision covers the same period and does not show progress.</p><div id="seriesList"></div>';
    if(el('following'))el('following').onsubmit=async e=>{
      e.preventDefault();
      const ccns=new FormData(e.target).getAll('peer');
      if(ccns.length>5){el('watchError').textContent='Select five or fewer.';return;}
      const btn=e.target.querySelector('button');btn.disabled=true;
      try{await api('/watch',{ccns});historyData=null;await watch();}
      catch(err){el('watchError').textContent=err.message;btn.disabled=false;}
    };
    const draw=()=>{
      const s=h.series.find(x=>x.code===el('series').value);
      const own=s.series[0][0];
      el('seriesList').innerHTML=s.series.map((rows,i)=>{
        const current=rows[0],prior=rows[1];
        const same=current&&own&&current.archive===h.archive&&own.archive===h.archive&&
          current.period.start===own.period.start&&current.period.end===own.period.end;
        let note='';
        if(i&&current)note=same?'Same period as your office.':'Different or older period. Direct comparison withheld.';
        if(i&&same&&current.change==='newer'&&own.change==='newer'&&prior.archive===s.series[0][1].archive&&
           prior.period.start===s.series[0][1].period.start&&prior.period.end===s.series[0][1].period.end){
          const gap=x=>Number((rows[x].value-s.series[0][x].value).toFixed(2));
          note+=' Difference from your score (theirs minus yours) went from '+gap(1)+' to '+gap(0)+(s.unit==='%'?' percentage points.':' points.');
        }
        return '<article><h3>'+esc(i?h.selected[i-1].name:'Your certification')+'</h3><p>'+note+'</p>'+
          (rows.map(r=>'<p><b>'+fmt(r.value,s.unit)+'</b> · '+date(r.period.start)+' to '+date(r.period.end)+
          '<br><small>Archive '+esc(r.archive)+' · '+({repeated:'Same data',revised:'Revised score',different:'Different window, no trend',
            newer:'Newer period',unavailable:'No earlier comparable observation'}[r.change])+'</small></p>').join('')||'No published scores.')+'</article>';
      }).join('');
    };
    el('series').onchange=draw;draw();
  }
  async function watch(){
    el('watch').textContent='Checking published measures…';
    try{historyData=historyData||await api('/history');showHistory(historyData);}
    catch(e){el('watch').textContent='History unavailable. Refresh and try again.';}
  }
  function meeting(){
    const section=(title,items)=>items.length?'<h2>'+title+'</h2>'+items.map(p=>{
      const task=p.recommendation && window.qualityGuides.select(p,{taskKey:p.recommendation.key});
      return '<article><h3>'+esc(p.label)+'</h3><p>'+esc(p.evidence)+'</p>'+
        (task?'<p><b>'+esc(task.owner)+'</b> · '+esc(task.title)+'</p><p>'+esc(task.reason)+'</p>'+steps(task):
        '<p>'+esc(p.hold||p.note)+'</p>')+'</article>';
    }).join(''):'';
    el('workspace').hidden=true;
    const root=el('meeting');root.hidden=false;
    root.innerHTML='<div class="row controls"><button id="return" class="light">Back to review</button><button id="print">Print / Save PDF</button></div>'+
      '<details class="controls card"><summary>Compare meeting preparation time</summary>'+
      '<p>Optional. Enter minutes for equivalent reports. These numbers stay on this page and are excluded from print.</p>'+
      '<div class="row"><label>Previous method<input type="number" min="0" id="oldMinutes"></label><label>With Best Hospice<input type="number" min="0" id="newMinutes"></label></div><output id="time"></output></details>'+
      '<h1>Quality meeting report</h1><h2>'+esc(data.name)+'</h2><p>'+(sample?'Fictional sample · ':'')+esc([data.city,data.state,data.ccn?'CCN '+data.ccn:''].filter(Boolean).join(' · '))+' · Prepared '+date(offset(0))+'</p>'+
      '<p>Decide which review to start, who owns it and what evidence would justify a change. For local process changes, compare the same activity over two 30-day periods.</p>'+
      '<h2>Open reviews and recent decisions</h2>'+(data.tasks.filter(t=>t.status!=='completed'||t.progress.at(-1)?.at>=offset(-30)).map(t=>
      '<article><b>'+esc(t.snapshot.title||t.snapshot.label)+'</b> · '+esc(t.snapshot.title?t.snapshot.label:t.snapshot.owner)+' · '+names[t.status]+' · Due '+date(t.due)+
      '<p>'+esc(t.snapshot.numerator)+' out of all '+esc(t.snapshot.denominator)+'</p>'+counts(t.progress.at(-1))+'</article>').join('')||
      '<p>No open tasks or completions in the last 30 days.</p>')+
      section('Suggested checks for this office',data.plans.filter(p=>p.recommendation))+
      section('Strengths to preserve',data.plans.filter(p=>p.kind==='Strength').slice(0,3))+
      section('Questions with limited evidence',data.plans.filter(p=>p.kind==='Review').slice(0,3))+
      '<p>Best Hospice calculations from published CMS data. Reporting periods can overlap and certifications may include multiple offices. Review local records before drawing conclusions. No comparison establishes cause or statistical significance.</p>';
    const compareTime=()=>{
      const previous=el('oldMinutes').valueAsNumber,current=el('newMinutes').valueAsNumber;
      el('time').textContent=previous>=0&&current>=0 ? Math.abs(previous-current)+' minutes '+(previous<current?'longer':previous===current?'difference':'saved')+' for this report, based on your entries.' : '';
    };
    el('newMinutes').oninput=el('oldMinutes').oninput=compareTime;
    el('return').onclick=route;el('print').onclick=()=>window.print();window.scrollTo(0,0);
  }
  function route(){
    if(!data)return;
    el('meeting').hidden=true;el('workspace').hidden=false;
    const key=['#tasks','#watch'].includes(location.hash)?location.hash.slice(1):'reviews';
    document.querySelectorAll('.panel').forEach(n=>n.hidden=n.id!==key);
    document.querySelectorAll('nav a').forEach(a=>a.toggleAttribute('aria-current',a.hash==='#'+key));
    if(key==='reviews')reviews();else if(key==='tasks')tasks();else watch();
    window.scrollTo(0,0);
  }
  async function load(msg=''){
    if(loading)return;
    loading=true;
    try{
      data=await api();
      if(sample) data.plans=window.qualityGuides.forOffice(data.plans,data.tasks);
      if(data.testOffice){
        el('sample').hidden=false;
        el('sample').textContent='Hawaii test office · Use fictional examples only. Saved tasks stay in this office. Test emails can go only to verified logins for this location.';
      }
      el('office').textContent=[data.name,data.city,data.state,data.ccn?'CCN '+data.ccn:''].filter(Boolean).join(' · ');
      el('scope').textContent=data.scope||'';
      el('tab').textContent='Tasks ('+data.tasks.filter(t=>t.status!=='completed').length+')';
      route();announce(msg);
    }catch(e){el('workspace').hidden=true;announce((msg?msg+' ':'')+e.message+' Refresh to load the latest review.');}
    finally{loading=false;}
  }
  el('generate').onclick=meeting;
  window.addEventListener('hashchange',()=>{announce('');route();});
  window.addEventListener('pageshow',e=>{if(e.persisted&&!sample) location.reload();});
  window.addEventListener('storage',e=>{if(!sample&&(!e.key||e.key==='provider_jwt'))location.reload();});

  // Fictional, in-memory walkthrough. No storage, login, network requests or email.
  const examplePeers=[{ccn:'demo1',name:'Juniper Valley Hospice',sharedZipCount:14},{ccn:'demo2',name:'Cottonwood Hospice',sharedZipCount:8}];
  let watched=[examplePeers[0]];
  function simulate(path,b){
    if(!path&&!data){
      const plans=[['H_011_01_OBSERVED','Visits in the final days of life',64,73,'Investigate'],
        ['H_012_02_OBSERVED','Gaps in nursing visits',8,5,'Investigate'],
        ['RECOMMEND_TBV','Would definitely recommend',91,84,'Strength'],
        ['H_012_00_OBSERVED','Care Index',8,9,'Investigate','of 10'],
        ['H_008_01_OBSERVED','Comprehensive assessment at admission',97,96,'Strength'],
        ['H_012_03_OBSERVED','Early live discharges',27,23,'Investigate'],
        ['H_012_04_OBSERVED','Late live discharges',31,31,'Review'],
        ['H_012_09_OBSERVED','Skilled nursing minutes on weekends',12,14,'Review'],
        ['H_012_10_OBSERVED','Visits near death',92,89,'Strength'],
        ['SUMMARY_STAR_RATING','Family caregiver survey rating',4,4,'Review','of 5 stars']
      ].map(([code,label,value,median,kind,unit='%'])=>{
        const [why,owner,check,trial,numerator,denominator,definition]=window.qualityGuides[code];
        return {code,label,value,median,kind,why,owner,check,trial,numerator,denominator,definition,unit,count:24,hasNarrow:true,ccn:'Sample',period:{start:'2024-01-01',end:'2025-12-31'},
          evidence:'Fictional sample with consistent narrower comparisons for gaps. '+fmt(value,unit)+' vs '+fmt(median,unit)+' median across 24 peers. Jan 2024 to Dec 2025.',
          note:'Review internal records first. A difference does not establish cause.'};
      });
      return {name:'Desert Willow Hospice',city:'Tucson',state:'AZ',ccn:'Sample',plans,canSend:true,canWatch:true,tasks:[
        {id:'example',code:plans[2].code,snapshot:window.qualityGuides.select(plans[2],{taskKey:'strengths'}),status:'in_progress',createdAt:offset(-12),due:offset(18),delivery:'sample',progress:[{at:offset(-10),before:[8,12],status:'in_progress'}]}]};
    }
    if(!path)return data;
    if(path==='/preview'){
      const p=window.qualityGuides.select(planFor(b.code),b);
      if(data.tasks.some(t=>t.code===b.code&&t.status!=='completed'&&(t.snapshot.taskKey||'base')===b.taskKey&&
          (b.taskKey!=='custom'||t.snapshot.title.toLowerCase()===p.title.toLowerCase()))) throw Error('This task is already open.');
      return {...b,id:'sample',...window.qualityGuides.message(p,b.due,data.name)};
    }
    if(path==='/create'){
      data.tasks.push({id:String(data.tasks.length),code:b.code,recipient:b.recipient,snapshot:window.qualityGuides.select(planFor(b.code),b),createdAt:offset(0),due:b.due,delivery:'sample',status:'planned',progress:[]});
      return {delivery:'sample'};
    }
    if(path==='/progress'){
      const task=data.tasks.find(t=>t.id===b.id);task.status=b.status;task.progress.push({...b,at:new Date().toISOString()});return {};
    }
    if(path==='/watch'){watched=examplePeers.filter(c=>b.ccns.includes(c.ccn));return {};}
    if(path==='/history')return {choices:examplePeers,selected:watched,archive:'2026-11-05',series:data.plans.map(p=>({...p,
      series:[null,...watched].map(c=>{
        const n=c?(c.ccn==='demo1'?(p.unit==='%'?3:1):-2):0;
        return [{archive:'2026-11-05',value:p.value+n,period:p.period,change:'newer'},
          {archive:'2026-08-19',value:p.value-1,period:{start:'2023-10-01',end:'2025-09-30'},change:'unavailable'}];
      })}))};
  }
  el('sample').hidden=!sample;
  if(sample)document.querySelector('nav a:last-child').href='provider-report.html?sample=1';
  load();
})();
