'use strict';
window.renderStaffView=function(card,office){
  const token=localStorage.getItem('provider_jwt'), rights=office.access.permissions;
  const add=(parent,tag,text)=>{
    const node=document.createElement(tag);node.textContent=text||'';parent.append(node);return node;
  };
  const root=add(card,'section'),areas=new Map();
  root.style.cssText='margin:24px 0;overflow-wrap:anywhere';
  let closed=false;
  const date=d=>d?new Date(d).toLocaleDateString():'';
  function clear(){
    closed=true;root.replaceChildren();
    add(root,'p','Access changed or could not be verified. Reload to check your location.');
  }
  async function read(path,method='GET',body){
    if(closed||localStorage.getItem('provider_jwt')!==token){clear();throw Error();}
    const response=await fetch('/api/provider/'+path,{method,cache:'no-store',
      headers:{Authorization:'Bearer '+token,'X-Provider-Location':office.id,'Content-Type':'application/json'},
      body:body?JSON.stringify(body):undefined});
    if([401,403].includes(response.status))clear();
    if(!response.ok||closed)throw Error();
    return response.json();
  }
  const recheck=async()=>{
    if(closed||document.hidden)return;
    try{
      const {activeProviderId,providers}=await read('locations');
      const current=providers.find(p=>p.id===office.id);
      if(!current||activeProviderId!==office.id||JSON.stringify(current.access)!==JSON.stringify(office.access))clear();
    }catch{clear()}
  };
  window.addEventListener('focus',recheck);setInterval(recheck,45000);
  function button(parent,label,handler){
    const b=add(parent,'button',label);b.type='button';b.className='dash-btn';b.onclick=handler;
    b.style.margin='6px 6px 6px 0';return b;
  }
  function area(key,label,show){
    if(!rights.includes(key))return;
    const block=add(root,'details');
    block.style.cssText='padding:16px;margin:14px 0;border:1px solid #ceddd6;border-radius:16px;background:white';
    const title=add(block,'summary',label);title.style.cssText='cursor:pointer;font-weight:650;color:#20594e';
    const content=add(block,'div');areas.set(block,content);
    block.ontoggle=()=>{
      content.replaceChildren();
      if(block.open)show(content);
    };
  }
  document.addEventListener('visibilitychange',()=>{
    if(document.hidden){for(const [block,content] of areas){block.open=false;content.replaceChildren();}}
    else recheck();
  });
  function entry(box,name,subtitle){
    const item=add(box,'article');item.style.cssText='border-top:1px solid #dfe8df;padding:16px 0;margin-top:12px';
    add(item,'strong',name||'Unnamed contact');add(item,'p',subtitle);return item;
  }
  add(root,'h2','Your access');
  add(root,'p',rights.length?'Open a section below to review records for this location.':'You have analytics access. Individual referrals and patient records are private.');
  const links=add(root,'p');
  for(const [text,url] of [['CMS and market insights','provider-intelligence.html'],['Monthly business review','provider-review.html'],['Monthly executive report','provider-report.html']]){
    const a=add(links,'a',text);a.href=url;a.style.cssText='display:inline-block;margin:4px 20px 4px 0;color:#18594e';
  }
  async function contacts(container,page=1){
    const box=document.createElement('div');container.replaceChildren(box);
    box.textContent='Loading referrals…';
    try{
      const data=await read('leads?since=all&limit=10&page='+page);
      box.textContent=data.total?'':'No referrals available.';
      for(const l of data.leads){
        const item=entry(box,l.clientName,[date(l.createdAt),l.zip,l.clientPhone,l.clientEmail].filter(Boolean).join(' · '));
        if(rights.includes('details'))add(item,'p',l.requestDetails||'No additional care details.');
        const state=add(item,'p','Status: '+l.outcomeStatusLabel);
        if(!rights.includes('status'))continue;
        const select=add(item,'select');select.setAttribute('aria-label','Referral status');
        const current={qualified:'contacted',no_response:'not_a_fit'}[l.outcomeStatus]||l.outcomeStatus;
        for(const [value,label] of Object.entries({new:'Received',contacted:'Contacted',admitted:'Admitted',not_a_fit:'Not a True Lead'})){
          select.add(new Option(label,value,false,value===current));
        }
        const save=button(item,'Save status',async()=>{
          select.disabled=save.disabled=true;
          try{
            const result=await read('leads/'+encodeURIComponent(l.leadId)+'/status','PATCH',{status:select.value});
            state.textContent='Saved: '+result.statusLabel;
          }catch{state.textContent='Could not confirm. Reopen referrals to check.';}
          finally{select.disabled=save.disabled=false;}
        });
      }
      if(page>1)button(box,'Previous',()=>contacts(container,page-1));
      if(page*data.pageSize<data.total)button(box,'Next',()=>contacts(container,page+1));
    }catch{box.textContent='Close and reopen to check referrals.';}
  }
  area('contacts','Referral contacts',contacts);
  area('files','Admission list',async container=>{
    const box=add(container,'div','Loading admissions…');
    try{
      const {admissions}=await read('patient-files');
      box.textContent=admissions.length?'Dates show when staff marked a referral admitted.':'No referrals marked admitted.';
      for(const a of admissions)entry(box,[a.firstName,a.lastName].filter(Boolean).join(' '),date(a.marked));
    }catch{box.textContent='Close and reopen to check admissions.';}
  });
  area('discharge','Discharge referrals',async container=>{
    const box=add(container,'div','Loading referrals…');
    try{
      const {referrals}=await read('discharge-inbox');box.textContent=referrals.length?'':'No new discharge referrals.';
      for(const r of referrals)entry(box,[r.patient_first,r.patient_last].filter(Boolean).join(' '),
        [r.patient_zip,r.care_type,r.urgency,r.planner_name,r.planner_phone,r.planner_email].filter(Boolean).join(' · '));
    }catch{box.textContent='Close and reopen to check referrals.';}
  });
  add(root,'p','For a change in access, contact your location administrator.');
};
