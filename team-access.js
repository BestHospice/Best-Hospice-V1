'use strict';
(()=>{
  const el=id=>document.getElementById(id),query=new URLSearchParams(location.search);
  const sample=query.get('sample')==='1',office=query.get('office');
  const url='/api/provider/team/'+encodeURIComponent(office||'');
  const fields=[
    ['contacts','Referral contacts','See names, phone numbers, email, ZIP, timing and current status.'],
    ['details','Care request details','Read extra information submitted by the family. Requires contacts.'],
    ['status','Update referral status','Mark progress, including contact and admission. Requires contacts.'],
    ['files','Admission list','See names and dates for referrals marked admitted. No document access.'],
    ['discharge','Discharge referrals','See patient names, ZIPs, care needs, urgency and planner contact details.']
  ];
  const textFor=list=>fields.filter(([k])=>list.includes(k)).map(([,label])=>label).join(', ')||'Analytics only';
  const box=k=>el('allow-'+k);
  function dependencies(){
    for(const key of ['details','status']){
      box(key).disabled=!box('contacts').checked;
      if(box(key).disabled)box(key).checked=false;
    }
  }
  for(const [k,label,note] of fields){
    const row=document.createElement('label'),check=document.createElement('input'),description=document.createElement('span'),hint=document.createElement('small');
    check.type='checkbox';check.id='allow-'+k;row.className='choice';description.textContent=label;hint.textContent=note;
    description.append(hint);row.append(check,description);el('choices').append(row);
  }
  box('contacts').onchange=dependencies;
  let data,editing,decision,busy=false;
  const sampleTeam={name:'Evergreen Hospice',city:'Honolulu',state:'HI',primary:'director@example.org',members:[
    {email:'quality@example.org',permissions:[],active:true,id:'quality'},
    {email:'intake@example.org',permissions:['contacts','status'],active:true,id:'intake'},
    {email:'care@example.org',permissions:['files'],active:false,id:'care'}
  ]};
  async function api(method='GET',item,body){
    if(sample){
      if(method==='POST')sampleTeam.members.push({...body,id:String(++sequence),active:false});
      if(method==='PATCH')Object.assign(item,body,{full:false});
      if(method==='DELETE')sampleTeam.members=sampleTeam.members.filter(x=>x!==item);
      return sampleTeam;
    }
    const token=localStorage.getItem('provider_jwt');
    if(!token||!office)throw Error('Open Team access from your location dashboard.');
    const r=await fetch(url+(item?'/'+encodeURIComponent(item.id):''),{method,cache:'no-store',
      headers:{Authorization:'Bearer '+token,'Content-Type':'application/json','X-Team-Access':'manage'},
      body:body?JSON.stringify(body):undefined});
    const result=await r.json();
    if(!r.ok)throw Error(result.error||'Reload to check your access.');
    return result;
  }
  let sequence=0;
  function open(member){
    editing=member;decision=null;el('fields').hidden=false;el('summary').hidden=true;
    el('error').textContent='';el('warning').hidden=!member?.full;
    el('heading').textContent=member?'Edit access':'Add employee';
    el('email').value=member?.email||'';el('email').readOnly=!!member;
    el('remove').hidden=!member;el('save').textContent='Review access';el('cancel').textContent='Cancel';
    for(const [k] of fields)box(k).checked=member?.permissions?.includes(k)||false;
    dependencies();el('edit').showModal();
  }
  async function render(message=''){
    data=await api();
    el('location').textContent=[data.name,data.city,data.state].filter(Boolean).join(' · ');
    el('primary').textContent=data.primary;el('people').replaceChildren();
    for(const m of data.members){
      const row=document.createElement('div'),title=document.createElement('strong'),desc=document.createElement('small'),
        badge=document.createElement('span'),col=document.createElement('div'),edit=document.createElement('button');
      row.className='person';title.textContent=m.email;desc.textContent=m.full?'Existing full access':textFor(m.permissions);
      badge.className=m.active?'pill':'pill waiting';badge.textContent=m.active?'Active':'Awaiting verification';
      edit.textContent='Edit access';edit.className='light';edit.setAttribute('aria-label','Edit access for '+m.email);
      edit.onclick=()=>open(m);col.append(title,desc);row.append(col,badge,edit);el('people').append(row);
    }
    el('notice').textContent=message;el('add').hidden=el('team').hidden=el('onboard').hidden=false;
  }
  function review(remove){
    const email=el('email').value.trim().toLowerCase(),permissions=fields.filter(([k])=>box(k).checked).map(([k])=>k);
    if(!editing&&(email===data.primary||data.members.some(m=>m.email===email))){
      el('error').textContent='This person is already on the team.';return;
    }
    decision={method:remove?'DELETE':editing?'PATCH':'POST',body:{email,permissions,version:editing?.version}};
    el('heading').textContent=remove?'Remove employee?':'Review access';
    el('summary').textContent=email+'\n'+el('location').textContent+'\n\n'+(remove?
      'Cancel verification or end access to this location. Other locations stay unchanged.':
      'Access after verification: '+(permissions.length?'Analytics, '+textFor(permissions):'Analytics only. No individual referral or patient records.')+
      (editing?.full?'\nThis removes full access, including billing and settings.':'')+'\n\nNo email will be sent.');
    el('summary').hidden=false;el('fields').hidden=el('remove').hidden=true;
    el('error').textContent='';el('save').textContent=remove?'Remove access':'Save access';el('cancel').textContent='Go back';el('cancel').focus();
  }
  el('add').onclick=()=>open(null);el('remove').onclick=()=>review(true);
  el('cancel').onclick=()=>{
    if(!decision)return el('edit').close();
    decision=null;el('fields').hidden=false;el('summary').hidden=true;el('remove').hidden=!editing;
    el('heading').textContent=editing?'Edit access':'Add employee';el('save').textContent='Review access';el('cancel').textContent='Cancel';
  };
  el('edit').oncancel=e=>{if(busy)e.preventDefault()};
  el('access').onsubmit=async e=>{
    e.preventDefault();if(busy)return;if(!decision)return review(false);
    el('save').disabled=el('cancel').disabled=busy=true;
    try{
      await api(decision.method,editing,decision.body);el('edit').close();
      await render(decision.method==='DELETE'?'Access removed for this location.':'Access saved. No email was sent.');
    }catch(err){
      el('edit').close();el('team').hidden=el('add').hidden=true;
      el('notice').textContent=err.message+' Refresh the page to check the current list.';
    }finally{el('save').disabled=el('cancel').disabled=busy=false;}
  };
  el('copy').onclick=async()=>{
    const text='Please open https://www.besthospice.com/provider-dashboard.html and choose Create account. Select '+el('location').textContent+
      ' and use your approved work email. Verify your email and set up two-step sign-in using your own cell or authenticator. If you already have an account, sign in and choose Verify additional locations on Dashboard home.';
    try{await navigator.clipboard.writeText(text);el('copy').textContent='Copied';}catch{el('copy').textContent='Select the instructions above to copy them.';}
  };
  if(sample){el('sample').hidden=false;el('back').hidden=true;el('copy').hidden=true;el('onboard').querySelector('a').replaceWith('Provider sign-in');}
  else {
    window.addEventListener('storage',e=>{if(!e.key||['provider_jwt','bhActiveLocation'].includes(e.key))location.reload();});
    window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
  }
  render().catch(err=>el('notice').textContent=err.message);
})();
