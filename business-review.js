(() => {
'use strict';
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
const sample=new URLSearchParams(location.search).get('sample')==='1';
const token=sample?null:localStorage.getItem('provider_jwt');
let tab='Review', data, selected, latest=0;
const fmt=(n,unit)=> Number(n.toFixed(2))+(unit==='%'?'%':' '+esc(unit));
const date=(s,month=false)=>s?new Date(s.length===7?s+'-01':s).toLocaleDateString('en-US',{month:month?'long':'short',day:month?undefined:'numeric',year:'numeric',timeZone:'UTC'}):'';
const interval=p=>date(p.start)+' to '+date(p.end);
const badge=(text,color='')=>`<span class="badge ${color}">${esc(text)}</span>`;
const action=(text,id,primary=false)=>`<button class="${primary?'primary':''}" data-do="${esc(id)}">${esc(text)} →</button>`;
const go=(text,path,primary=false)=>`<a class="btn ${primary?'primary':''}" href="${esc(path)}">${esc(text)} →</a>`;
const navLink=(text,path)=>`<a href="${esc(path)}">${esc(text)}</a>`;
const options=(items,value)=>items.map(([id,text])=>`<option value="${esc(id)}" ${id===value?'selected':''}>${esc(text)}</option>`).join('');
const kpis=items=>'<div class="kpis">'+items.map(([label,count,detail])=>`<div>${esc(label)}<strong>${esc(count)}</strong><small>${esc(detail)}</small></div>`).join('')+'</div>';
const diff=(m,other=m.median)=>{
 const d=Number((m.value-other).toFixed(2));
 const unit=m.unit==='%'?'percentage point':m.unit.includes('star')?'star':'point';
 return d?Math.abs(d)+' '+unit+(Math.abs(d)===1?'':'s')+(d>0?' above':' below'):'Equal to';
};
const delta=m=>diff(m)+' the median';
const byCode=c=>data.rows.find(m=>m.code===c);
const direction=m=>m.code==='H_012_09_OBSERVED'?'Descriptive only':m.lower?'Lower is better':'Higher is better';
const labels={Investigate:'Review this gap',Strength:'Strength',Review:'Context only'};
const tone=m=>m.kind==='Investigate'?'amber':m.kind==='Strength'?'':'neutral';
const measure=m=>{
 const max=m.unit==='%'?100:m.unit.includes('star')?5:10;
 const mark=(v,k)=>`<i class="dot ${k}" style="left:${Math.min(100,Math.max(0,100*v/max))}%"></i>`;
 return `<div class="measure"><div class="line"><b>${esc(m.label)}</b><span class="score">${fmt(m.value,m.unit)}</span></div>
 <div class="bar" aria-hidden="true">${mark(m.median,'median')}${mark(m.value,'')}</div>
 <div class="line"><small>Median ${fmt(m.median,m.unit)} · ${m.count} peers</small>${badge(delta(m),tone(m))}</div></div>`;
};
const legend='<div class="legend"><span><i class="dot"></i> Your score</span><span><i class="dot median"></i> Local median</span></div>';
const title=(heading,sub,tools='')=>`<div class="titlebar"><div><div class="eyebrow">${esc(data.location)}</div>
<h1>${esc(heading)}</h1><p>${esc(sub)}</p></div><div class="tools">${tools}</div></div>`;
const step=(n,title,body)=>`<div class="step"><div class="number">0${n}</div><div><h3>${esc(title)}</h3>${body}</div></div>`;
const cta=m=>data.access.limited?'':
 go('Review & assign','provider-actions.html?'+(sample?'sample=1&':'')+'measure='+encodeURIComponent(m.code),true);
const change=m=>{
 const c=m.change;
 if(c?.kind==='newer')return 'Newer period. Previously '+fmt(c.previous.value,m.unit)+' for '+interval(c.previous)+'.';
 if(c?.kind==='revised')return 'Same period, revised from '+fmt(c.previous.value,m.unit)+'.';
 return ({repeated:'Same score and reporting period.',different:'Different window lengths. No trend inferred.'})[c?.kind]||'No comparable prior score.';
};
function evidence(m){
 return `<details><summary>${esc(m.label)} · ${fmt(m.value,m.unit)}</summary><div class="stack">
 <p>${badge(labels[m.kind],tone(m))} ${delta(m)} of ${fmt(m.median,m.unit)} across ${m.count} peers. ${direction(m)}. ${m.code==='H_012_09_OBSERVED'?'':(m.ties?'Tied at':'Ranked')+' '+m.rank+' of '+(m.count+1)+' including you.'}</p>
 <p>${esc(m.why)}</p><p class="small">${interval(m.period)} · ${change(m)} ${esc(m.note)}</p>
 ${m.action?'<p><b>'+esc(m.action.owner)+'</b> · '+esc(m.action.check)+'</p>'+cta(m):'<p>'+esc(m.hold)+'</p>'}</div></details>`;
}
function focus(m){
 if(!m)return '<div class="panel"><h2>No reliable comparison yet</h2><p class="foot">The review needs a verified hospice certification, published scores and enough comparable peers. Missing results are left blank.</p></div>';
 const second=byCode(data.contrast);
 const subject=m.action?.title || m.label;
 const explanation=second?`${esc(second.label)} was ${diff(second)} the local median, while ${esc(m.label.toLowerCase())} was ${diff(m)}. These scores cover the same period.${m.lower?' A lower value is better on this measure.':''}`:
 `${esc(m.label)} was ${delta(m)}. ${esc(m.hold||m.note)}`;
 const coverage=m.action?.taskKey==='backup' && m.code==='H_011_01_OBSERVED';
 const paired=coverage && second?.code==='RECOMMEND_TBV';
 return `<div class="grid"><section class="hero"><div class="tagline">${m.kind==='Strength'?'Practice to preserve':m.kind==='Review'?'Context only':'Meeting focus'} · ${esc(m.action?.owner||'Quality team')}</div>
 <h2>${coverage?'Who takes the visit when plans change?':esc(subject)}</h2>
 <p>${paired?'Your recommendation score is above the local median, but your final-days visit rate is below it. Start by checking whether a backup accepted each reassigned visit.':explanation}</p>
 ${m.action?action('See the 30-day plan','plan'):action('Compare results','Peers')}</section>
 <section class="panel"><div class="eyebrow">Local comparison</div><h2>${second?'Two signals to discuss':'Where you stand'}</h2>${legend}${measure(m)}${second?measure(second):''}
 <p class="foot" style="margin-bottom:0">${interval(m.period)}</p></section></div>`;
}
function plan(m){
 const t=m?.action;
 if(!t)return '';
 return `<div id="plan" class="section line"><h2>30-day action plan</h2>${badge('Suggested owner · '+t.owner)}</div>
 <section class="panel">
 ${step(1,t.title,'<p>'+esc(t.check)+'</p><p class="small">'+esc(t.definition)+'</p>')}
 ${step(2,'Only change what the review confirms','<p>'+esc(t.trial)+'</p>')}
 ${step(3,'Check back in 30 days',`<p>Compare the previous 30 days with the next 30 using the same counting rules.</p><p><b>${esc(t.numerator)}</b> ÷ ${esc(t.denominator)}.</p>
 <div class="tools">${cta(m)}<small>Local check only. No CMS change is assumed.</small></div><div id="simulation"></div>`)}</section>`;
}
function activity(){
 const a=data.activity;
 if(!a)return '';
 return `<h2 class="section">${date(data.month,true)} activity</h2>`+kpis([['Matched','matched'],['Sent','sent'],['Marked admitted','admitted'],['No update','pending']].map(([title,key])=>[title,a.current[key],a.prior[key]+' in '+date(data.priorMonth,true)]))+
 '<p class="sub">Unique requests by month created (UTC). Sent counts notifications recorded as sent. Receipt is unconfirmed. Outcomes are entered by the team. Access to requests is always free.</p>';
}
function progress(){
 const tasks=data.tasks;
 if(data.access.limited)return '<p>Ask a location administrator to review team tasks.</p>';
 const count=status=>tasks.filter(t=>t.status===status).length;
 const rate=a=>a?esc(a[0])+' of '+esc(a[1])+' ('+Math.round(a[0]/a[1]*100)+'%)':'No count';
 return `<div class="section line"><h2>Team follow-through</h2>${go('Manage tasks','provider-actions.html'+(sample?'?sample=1':'')+'#tasks')}</div>
 ${kpis([['Planned',count('planned'),'Awaiting start'],['In progress',count('in_progress'),'Under review'],['Completed',count('completed'),'All time'],['Past due',tasks.filter(t=>t.late).length,'Still open']])}
 <section class="panel">${tasks.map(t=>`<div class="row"><div class="line"><h3>${esc(t.title)}</h3>${badge(t.status.replace('_',' '),t.late?'amber':'')}</div>
 <p>${esc(t.owner)} · ${t.assigned?'Assignee on file':'No assignee recorded'} · ${t.late?'Past due':'Due'} ${date(t.due)}</p>
 ${t.before?`<p class="small">${esc(t.metric||'Local count')}<br>Before <b>${rate(t.before)}</b> · After <b>${rate(t.after)}</b></p>`:''}
 ${t.result?'<small>'+esc({measured:'Test measured',no_change:'No change indicated',inconclusive:'Inconclusive'}[t.result])+'</small>':''}</div>`).join('')||'No tasks recorded for this location.'}</section>`;
}
function meetingUpdate(){
 const moved=data.rows.filter(m=>['newer','revised'].includes(m.change?.kind));
 const upcoming=data.tasks.find(t=>t.status!=='completed');
 const changeNotes=moved.slice(0,3).map(m=>{
  const c=m.change;
  return '<p><b>'+esc(m.label)+'</b> · '+fmt(c.previous.value,m.unit)+' → '+fmt(m.value,m.unit)+
   (c.kind==='newer'?' in a newer reporting period.':' after a revision to the same period.')+
   '<br><small>'+interval(c.previous)+' compared with '+interval(m.period)+'</small></p>';
 }).join('');
 const task=upcoming?'<p><b>'+esc(upcoming.title)+'</b> · '+esc(upcoming.owner)+' · '+(upcoming.late?'Past due ':'Due ')+date(upcoming.due)+'</p>':'<p>No open tasks.</p>';
 return '<div class="grid section"><section class="panel stack"><div class="eyebrow">CMS releases</div><h3>What changed?</h3>'+
 (changeNotes||'<p>No newer or revised results to highlight among these comparisons. A repeated CMS period is not a new observation.</p>')+
 '</section><section class="panel stack"><div class="eyebrow">Team follow-up</div><h3>Next on the agenda</h3>'+
 (data.access.limited?'<p>Ask the location administrator to review tasks.</p>':task+action('See progress','Tasks'))+'</section></div>';
}
function review(){
 const m=byCode(data.lead)||byCode(data.strengths[0])||data.rows[0];
 return focus(m)+plan(m)+`<div class="grid section">${[['Opportunities',data.priorities],['Strengths',data.strengths]].map(([name,codes])=>`<section class="panel"><h2>${name}</h2>${codes.length?codes.map(c=>evidence(byCode(c))).join(''):'<p class="foot">No supported finding in this category.</p>'}</section>`).join('')}</div>`+
 meetingUpdate()+activity();
}
function peers(){
 const m=byCode(selected)||byCode(data.lead)||data.rows[0];
 if(!m)return focus(null);
 selected=m.code;
 const peers=data.peers.filter(p=>Number.isFinite(p.scores[m.code]));
 return `<div class="grid"><div class="panel"><label>Choose a measure<select id="measure">${options(data.rows.map(r=>[r.code,r.label]),m.code)}</select></label>
 ${legend}${measure(m)}<p class="foot">${direction(m)} · ${interval(m.period)}</p></div>
 <div class="panel stack"><div class="eyebrow">Reading this comparison</div><h2>${esc(labels[m.kind])}</h2><p>${esc(m.why)}</p><p class="small">${change(m)} ${esc(m.note)}</p></div></div>
 <div class="line section"><h2>Hospices in your service area</h2>${badge(peers.length+' shown')}</div>
 <section class="panel"><p class="small">${sample?'Four fictional peers shown from the example group. ':''}Sorted by shared ZIPs. Only published results from the same reporting period are shown. ZIP overlap alone cannot establish direct competition or market share.</p>
 ${peers.length?`<table><thead><tr><th>Hospice</th><th>Shared ZIPs</th><th>Score</th><th>Compared with you</th></tr></thead><tbody>
 ${peers.map(p=>{
 const value=p.scores[m.code], ahead=m.lower?value<m.value:value>m.value;
 return `<tr><td><b>${esc(p.name)}</b><small>CCN ${esc(p.ccn)}</small></td><td data-label="Shared ZIPs">${p.sharedZipCount}</td>
 <td data-label="Score">${fmt(value,m.unit)}</td><td data-label="Compared with you">${badge(value===m.value?'Same score':m.code==='H_012_09_OBSERVED'?(value>m.value?'Higher share':'Lower share'):ahead?'Ahead':'Behind',value===m.value||m.code==='H_012_09_OBSERVED'?'neutral':ahead?'amber':'')}</td></tr>`}).join('')}</tbody></table>`:'<p class="foot">Named comparisons unavailable.</p>'}</section>
 ${plan(m)}<h2 class="section">Evidence by measure</h2>${data.rows.map(evidence).join('')}`;
}
function render(){
 $('nav').innerHTML=sample?badge('Fictional preview'):navLink('← Dashboard','provider-dashboard-home.html');
 const controls=`<select aria-label="Referral activity month" title="Referral activity month" id="months" ${tab!=='Review'?'hidden':''}>${options(data.months.map(m=>[m,date(m,true)]),data.month)}</select><button data-do="print">Print / Save PDF</button>`;
 const tabs=[['Review','Review'],['Peers','Competitors']];
 if(!data.access.limited)tabs.push(['Tasks','Progress']);
 const navigation=tabs.map(([key,text])=>`<button data-do="${key}" aria-pressed="${tab===key}">${text}</button>`).join('');
 $('app').innerHTML=title('Monthly business review',data.address+' · Prepared '+date(data.generated),controls)+
 `<div class="print">${sample?'Fictional example · ':''}${tab} · Activity for ${date(data.month,true)}</div>`+
 (`<div class="tabs">${navigation}</div>${tab==='Review'?review():tab==='Peers'?peers():progress()}`)+
 `<div class="foot"><p>${data.ccn?esc(data.facility)+' · CCN '+esc(data.ccn)+' · CMS release '+esc(data.release):'CMS comparison unavailable.'}</p>
 <p>${esc(data.scope||'Offices sharing a certification share its scores.')} The selected month changes referral activity only. Quality uses the latest available CMS release. Tasks reflect current records.</p>
 <p>Best Hospice calculates medians from at least five other certifications sharing service ZIPs and reporting for the same period. Priorities require a consistent difference in a narrower group. A difference cannot establish cause or statistical significance.</p></div>`+
 `<div class="tools">${go('Open executive report','provider-report.html'+(sample?'?sample=1':''))}</div>`;
 $('months').onchange=e=>load(e.target.value);
 if($('measure'))$('measure').onchange=e=>{selected=e.target.value;render();$('measure').focus();};
}
async function load(month){
 const request=++latest;
 $('status').textContent='';$('app').replaceChildren();
 if(sample){data=demo;render();return;}
 try{
   const path='/api/provider/business-review'+(month?'?month='+encodeURIComponent(month):'');
   if(!token)return location.replace('provider-dashboard.html');
   const res=await fetch(path,{cache:'no-store',credentials:'same-origin',headers:{Authorization:'Bearer '+token}});
   if(request!==latest)return;
   if(res.status===401)return location.replace('provider-dashboard.html');
   if(!res.ok)throw Error();
   const result=await res.json();
   if(request!==latest)return;
   data=result;
   if(localStorage.getItem('provider_jwt')!==token)return location.reload();
   render();
 }catch{$('status').textContent='Could not open this workspace. Refresh or return to your dashboard.';}
}
document.addEventListener('click',e=>{
 const k=e.target.closest('button')?.dataset.do;
 if(k==='print')return window.print();
 if(k==='plan')return $('plan')?.scrollIntoView({block:'start'});
 if(!['Tasks','Review','Peers'].includes(k))return;
 tab=k;
 render();window.scrollTo(0,0);
});
if(!sample){
 window.addEventListener('storage',e=>{if(!e.key||['provider_jwt','bhActiveLocation'].includes(e.key))location.reload();});
 window.addEventListener('pageshow',e=>{if(e.persisted)location.reload();});
}
// Standalone examples never request account data or send mail.
const demo=sample && (()=>{
 const rows=[
 ['H_011_01_OBSERVED','Visits in the final days of life',64,73,19,'Investigate','Check for an in-person RN or medical social worker visit on at least two of the final three days of eligible stays. A low rate does not explain why visits changed.'],
 ['H_012_02_OBSERVED','Gaps in nursing visits',8,5,18,'Investigate','Check the reason behind longer intervals before drawing conclusions about coverage.'],
 ['RECOMMEND_TBV','Would definitely recommend',91,84,4,'Strength','Look at recent caregiver comments for a practice families valued.'],
 ['H_008_01_OBSERVED','Comprehensive assessment at admission',97,96,8,'Strength','Review how the team records assessment items at admission.']
 ].map(([code,label,value,median,rank,kind,why],i)=>({code,label,value,median,rank,kind,why,unit:'%',lower:i===1,count:24,
   period:{start:'2024-01-01',end:'2025-12-31'},change:i?{kind:'repeated'}:{kind:'newer',previous:{value:61,start:'2023-01-01',end:'2024-12-31'}},
   note:'The direction holds for hospices sharing two or more ZIP codes.'}));
 rows[0].action={taskKey:'backup',owner:'Visit scheduler',title:'Check five visits that needed a backup',
 check:'Open the last five shift logs for final-days visits that needed a replacement. Did someone accept each visit before it was due?',
 definition:'Skip visits the family no longer wanted or needed.',trial:'If a visit went unclaimed, have the shift lead confirm the backup’s name and time before handing over.',
 numerator:'Visits accepted before the due time',denominator:'visits needing a backup'};
 rows[1].hold='A scheduling review is in progress.';
 return {location:'Desert Willow Hospice',address:'Tucson, Arizona',facility:'Desert Willow Hospice',ccn:'Sample',month:'2026-12',months:['2026-12'],priorMonth:'2026-11',
 generated:'2027-01-02',release:'2026-11-05',rows,access:{full:true},gapCount:2,strengthCount:2,preview:rows[0],
 lead:rows[0].code,contrast:rows[2].code,priorities:rows.slice(0,2).map(m=>m.code),strengths:rows.slice(2).map(m=>m.code),
 activity:{current:{matched:15,sent:12,admitted:3,pending:2},prior:{matched:11,sent:9,admitted:2,pending:2}},
 tasks:[{title:'Confirm new times for rescheduled visits',due:'2027-01-08',assigned:true,status:'in_progress',owner:'Visit scheduler',metric:'Times confirmed / visits moved',before:[6,10]},
 {title:'Find a communication habit to keep',due:'2026-12-20',assigned:true,status:'completed',owner:'Patient experience lead',result:'measured',before:[3,5],after:[4,5],metric:'Comments naming a practice / comments read'}],
 peers:[['Juniper Valley Hospice',14,79,4,88,95],['Cottonwood Hospice',8,72,6,93,96],['Canyon Rose Hospice',6,60,9,80,98],['Mesa Sky Hospice',5,75,7,83,94]].map(([name,sharedZipCount,...s],i)=>({name,sharedZipCount,ccn:'Demo '+(i+1),scores:Object.fromEntries(rows.map((m,j)=>[m.code,s[j]]))}))};
})();
load();
})();
