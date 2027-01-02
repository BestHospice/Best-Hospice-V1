'use strict';
// Invoked only from test-mfa-dashboards with a disposable local database.
const assert=require('node:assert/strict'), crypto=require('crypto'), otp=require('otpauth');
module.exports=async function teamTest({db,browser,origin,adminPage,step}){
  assert(origin.startsWith('http://127.0.0.1:'));
  const primary='leader@example.invalid',employee='staff@example.invalid';
  const p=await db.provider.create({data:{name:'Evergreen Hospice',address:'Fictional',state:'OR',zip:'97035',city:'Lake Oswego',
    serviceRadiusKm:1,lat:0,lon:0,providerLoginEmail:primary,email:'office@example.invalid'}});
  const id=p.id, path='/api/provider/team/'+id;
  const {createProviderEnrollment}=require('../provider-enrollment');
  const enroll=createProviderEnrollment({prisma:db,secret:crypto.randomUUID(),hashPassword:async()=>'test'});
  const mfa=require('../provider-mfa')({prisma:db,signingKey:process.env.PROVIDER_JWT_SECRET,keyBase64:process.env.PROVIDER_MFA_KEY,sendCode:async()=>{}});
  async function session(email){
    const start=await enroll.start({providerId:id,providerEmail:email});
    const verified=await enroll.complete({providerId:id,email,challengeId:start.challengeId,code:start.delivery.code,password:crypto.randomUUID()});
    assert.equal(verified.status,'enrolled');
    const u=await db.providerUser.findUnique({where:{email}});
    const setup=await mfa.begin(u.id,{justEnrolled:true});
    const code=new otp.TOTP({secret:setup.manualKey}).generate();
    const verifiedMfa=await mfa.finish({challenge:setup.challenge,code});assert(verifiedMfa.token);
    const ctx=await browser.newContext({viewport:{width:375,height:810},serviceWorkers:'block'});
    await ctx.route('**/*',route=>new URL(route.request().url()).origin===origin?route.continue():route.abort());
    await ctx.addInitScript(value=>localStorage.setItem('provider_jwt',value),verifiedMfa.token);
    const pg=await ctx.newPage();pg.setDefaultTimeout(4000);
    const api=async (url,method='GET',body,location=id)=>{
      const r=await ctx.request.fetch(origin+url,{method,data:body,headers:{
        Authorization:'Bearer '+verifiedMfa.token,'X-Team-Access':'manage','X-Provider-Location':location}});
      return {code:r.status(),data:await r.json()};
    };
    return {pg,api,ctx};
  }
  step('team owner enrollment');
  const owner=await session(primary);
  assert.equal((await owner.api(path)).code,403);
  const detail=await adminPage.context().newPage();
  detail.setDefaultTimeout(5000);
  await detail.goto(origin+'/admin-provider-detail.html?id='+encodeURIComponent(id));
  const assign=async enable=>{
    const button=detail.locator('#team-owner');
    await button.filter({hasText:enable?'Make primary user':'Remove team management'}).waitFor();
    detail.once('dialog',async dialog=>{
      const valid=dialog.message().includes(p.name)&&(!enable||dialog.message().includes(primary));
      if(valid)await dialog.accept();else await dialog.dismiss();
    });
    await button.click();
    await button.filter({hasText:enable?'Remove team management':'Make primary user'}).waitFor();
  };
  step('confirm location admin on provider detail page');
  await assign(true);
  const {pg,api}=owner;
  await pg.goto(origin+'/provider-dashboard-home.html');
  await pg.click('#practice-link');
  await pg.click('#manage-team');await pg.waitForSelector('#add');
  step('approve limited employee');
  await pg.click('#add');await pg.fill('#email',employee);
  assert(await pg.isDisabled('#allow-status'));assert.equal(await pg.locator('#choices input:checked').count(),0);
  await pg.click('#save');await pg.click('#save');
  await pg.waitForSelector('#people .person');
  assert(await pg.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  const staff=await session(employee),list=async()=>(await api(path)).data.members;
  const grant=(await list())[0];assert(grant.active);assert.deepEqual(grant.permissions,[]);
  const lead=await db.lead.create({data:{submittedBy:'synthetic',firstName:'Synthetic',zip:'97035',services:'Test detail',
    notifications:{create:{providerId:id,status:'sent'}}}});
  const get='/api/provider/leads?since=all',status='/api/provider/leads/'+lead.id+'/status';
  const change=(m,permissions)=>api(path+'/'+m.id,'PATCH',{email:employee,version:m.version,permissions});
  step('verify default boundaries');
  await staff.pg.goto(origin+'/provider-dashboard-home.html');
  await staff.pg.getByText(/You have analytics access/).waitFor();
  for(const url of [path,get,'/api/provider/patient-files','/api/provider/discharge-inbox','/api/provider-dashboard/metrics','/api/provider/job-seekers']){
    assert([401,403].includes((await staff.api(url)).code),url);
  }
  for (const route of ['/api/provider/intelligence/capabilities','/api/provider/overview','/api/provider/executive-report']){
    const report=await staff.api(route);
    assert.equal(report.code,200,route);
    assert(!JSON.stringify(report.data).includes('Synthetic'));
  }
  assert.equal((await staff.api(path,'POST',{email:'other@example.invalid',permissions:[]})).code,403);
  assert.equal((await staff.api('/api/provider/billing','POST',{providerId:id,plan:'partner'})).code,403);
  assert.equal((await api(path+'-other')).code,403);
  assert.equal((await change(grant,['status'])).code,400);
  assert.equal((await change(grant,['manager'])).code,400);
  assert.equal((await change(grant,['contacts'])).code,200);
  assert.equal((await change(grant,['contacts','details'])).code,409);
  step('contact only and stale location');
  const one=await staff.api(get);
  assert.equal(one.code,200);assert.equal(one.data.leads[0].clientName,'Synthetic');
  assert(!Object.hasOwn(one.data.leads[0],'requestDetails'));
  assert(!Object.hasOwn(one.data.leads[0],'submittedBy'));
  assert.equal((await staff.api(get,'GET',undefined,'wrong')).code,403);
  assert.equal((await staff.api(status,'PATCH',{status:'contacted'})).code,403);
  assert.equal((await change((await list())[0],['contacts','details','status','files'])).code,200);
  assert.equal((await staff.api(get)).data.leads[0].requestDetails,'Test detail');
  assert.equal((await staff.api(status,'PATCH',{status:'admitted'})).code,200);
  assert.equal((await staff.api('/api/provider/patient-files')).data.admissions.length,1);
  assert.equal((await staff.api('/api/provider/discharge-inbox')).code,403);
  step('revoke during active session');
  await staff.pg.reload();await staff.pg.getByText('Referral contacts',{exact:true}).click();
  await staff.pg.getByText('Test detail',{exact:true}).waitFor();
  const current=(await list())[0];
  assert.equal((await api(path+'/'+grant.id,'DELETE',{email:employee,version:current.version})).code,200);
  assert.equal((await staff.api(get)).code,403);
  await staff.pg.evaluate(()=>window.dispatchEvent(new Event('focus')));
  await staff.pg.getByText(/Access changed/).waitFor();
  assert.equal(await staff.pg.getByText('Test detail',{exact:true}).count(),0);
  step('limit a previously authorized full-access account');
  const prior='existing@example.invalid';
  const original=await db.providerDashboardGrant.create({data:{providerId:id,email:prior}});
  const legacy=await session(prior);
  await legacy.pg.goto(origin+'/provider-dashboard-home.html');
  await legacy.pg.locator('#welcome').filter({hasText:p.name}).waitFor();
  assert.equal((await legacy.api(get)).code,200);
  assert.equal((await legacy.api(path)).code,403);
  const previous=(await list()).find(m=>m.email===prior);
  assert(previous.full);
  assert.equal((await api(path+'/'+original.id,'PATCH',{email:prior,version:previous.version,permissions:[]})).code,200);
  assert.equal((await legacy.api(get)).code,403);
  await legacy.pg.evaluate(()=>window.dispatchEvent(new Event('focus')));
  await legacy.pg.getByText(/You have analytics access/).waitFor();
  await legacy.ctx.close();
  await assign(false);await detail.close();assert.equal((await owner.api(path)).code,403);
  assert.equal(await db.adminAuditLog.count({where:{targetId:id,action:{startsWith:'TEAM_'}}}),7);
  await owner.ctx.close();await staff.ctx.close();
  step('shared inbox replacement');
  const shared='info.test@example.invalid',next='named@example.invalid';
  await db.provider.update({where:{id},data:{providerLoginEmail:shared,email:shared,secondaryContactEmail:'delivery@example.invalid'}});
  const group=await db.providerUser.create({data:{email:shared,passwordHash:'dummy',emailVerifiedAt:new Date(),activeProviderId:id,links:{create:{providerId:id}}}});
  assert.equal((await enroll.start({providerId:id,providerEmail:shared})).status,'manual_review');
  assert.equal((await mfa.begin(group.id,{verifiedHash:'dummy'})).http,403);
  const review=await adminPage.context().newPage();
  review.setDefaultTimeout(4500);
  await review.goto(origin+'/admin-provider-detail.html?id='+id);
  await review.waitForSelector('#candidate');
  assert(await review.isHidden('#access-form'));
  await review.fill('#candidate',next);
  review.on('dialog',d=>d.message().includes(next)&&d.message().includes(p.name)?d.accept():d.dismiss());
  await review.getByRole('button',{name:'Approve analytics only'}).click();
  await review.locator('#candidates').getByText(/Waiting for verified/).waitFor();
  const premature=await review.evaluate(async id=>{
    const url='/api/admin/providers/'+id+'/team-admin';
    const current=await (await fetch(url)).json();
    return (await fetch(url,{method:'PUT',headers:{'Content-Type':'application/json','X-Team-Access':'manage'},
      body:JSON.stringify({...current.candidates[0],primary:current.primary,action:'transfer',confirmed:true})})).status;
  },id);
  assert.equal(premature,409);
  const named=await session(next);
  assert.equal((await named.api(get)).code,403);
  assert.equal((await named.api(path)).code,403);
  await review.reload();
  await review.getByRole('button',{name:'Transfer admin access'}).click();
  await review.getByRole('button',{name:'Remove team management rights'}).waitFor();
  const final=await db.provider.findUnique({where:{id}});
  assert.equal(final.providerLoginEmail,next);assert.equal(final.email,shared);
  assert.equal(final.secondaryContactEmail,'delivery@example.invalid');
  assert.equal(await db.providerUserProvider.count({where:{providerId:id,providerUserId:group.id}}),0);
  assert.equal((await named.api(path)).code,200);
  await review.close();await named.ctx.close();
  console.log('PASS shared login held, named user verified before transfer, office notification addresses preserved');
  console.log('PASS office admin designation, mobile approval, employee enrollment and MFA, permission boundaries, audit trail, revocation');
};
