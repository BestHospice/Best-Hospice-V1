'use strict';

// A team manager must be explicitly designated by Best Hospice AND still be
// the verified primary login for this location. Notification mailboxes do not qualify.
const {randomUUID}=require('node:crypto');
const {validEmail,roleInbox,personalLoginMessage}=require('./provider-dashboard-access');
const normalize=v=>typeof v==='string'?v.trim().toLowerCase():'';
const rights=['contacts','details','status','files','discharge'];
function fail(status,message){throw Object.assign(Error(message),{publicStatus:status});}
function parse(input){
  if(!Array.isArray(input)||input.length>rights.length||input.some(k=>!rights.includes(k)))
    fail(400,'Choose only the listed permissions.');
  if((input.includes('details')||input.includes('status'))&&!input.includes('contacts'))
    fail(400,'Allow referral contacts first.');
  return rights.filter(k=>input.includes(k));
}

// Read membership and scope together on each request, never from JWT claims.
// SQL NULL denotes the original platform-issued full access. Unknown staff
// permission data never grants access to individual referrals.
async function accessFor(db,userId){
  const rows=await db.$queryRaw`
    SELECT l."providerId", l."teamManager", p."internalRole", u."emailVerifiedAt",
      lower(trim(p."providerLoginEmail"))=lower(trim(u.email)) AS primary_login,
      g."staffPermissions" IS NOT NULL AS limited, g."staffPermissions" AS permissions
    FROM "ProviderUserProvider" l
    JOIN "ProviderUser" u ON u.id=l."providerUserId"
    JOIN "Provider" p ON p.id=l."providerId"
    LEFT JOIN "ProviderDashboardGrant" g ON g."providerId"=l."providerId" AND g.email=lower(trim(u.email))
    WHERE l."providerUserId"=${userId}`;
  return new Map(rows.map(r=>[r.providerId,{
    manager:Boolean(!r.limited&&r.teamManager&&r.primary_login&&r.emailVerifiedAt&&r.internalRole===null),
    limited:r.limited,
    permissions:r.limited&&Array.isArray(r.permissions)?rights.filter(k=>r.permissions.includes(k)):[]
  }]));
}
function allows(role,scope){
  return Boolean(role&&(!role.limited||scope==='analytics'||(rights.includes(scope)&&role.permissions.includes(scope))));
}
async function audit(tx,actor,providerId,action,subject,permissions){
  await tx.adminAuditLog.create({data:{id:randomUUID(),adminIdentifier:actor,action,
    targetType:'provider',targetId:providerId,metadataJson:JSON.stringify({subject,permissions})}});
}
async function office(tx,id){
  const p=await tx.provider.findUnique({where:{id},select:{id:true,name:true,city:true,state:true,internalRole:true,providerLoginEmail:true}});
  if(!p||p.internalRole!==null)fail(403,'Team management is unavailable for this location.');
  return p;
}
async function designation(tx,providerId,body){
  const p=await office(tx,providerId),primary=normalize(p.providerLoginEmail);
  const links=await tx.providerUserProvider.findMany({where:{providerId},include:{providerUser:{select:{email:true,emailVerifiedAt:true}}}});
  if(roleInbox(primary))return replaceShared(tx,providerId,primary,links,body);
  const owner=links.find(l=>l.providerUser.email===primary&&l.providerUser.emailVerifiedAt);
  const g=primary&&await tx.providerDashboardGrant.findUnique({where:{providerId_email:{providerId,email:primary}}});
  const eligible=!!owner&&g?.staffPermissions==null;
  const active=links.find(l=>l.teamManager);
  if(body){
    if(body.primary!==primary||typeof body.enable!=='boolean'||body.current!==(active?.id||null))
      fail(409,'The primary login changed. Refresh and review this location.');
    if(body.enable&&!eligible)fail(409,'The primary user must finish verification first.');
    await tx.providerUserProvider.updateMany({where:{providerId,teamManager:true},data:{teamManager:false}});
    if(body.enable)await tx.providerUserProvider.update({where:{id:owner.id},data:{teamManager:true}});
    await audit(tx,'admin_session',providerId,body.enable?'TEAM_ADMIN_ENABLED':'TEAM_ADMIN_DISABLED',body.enable?owner.id:active?.id);
    return {ok:true};
  }
  return {primary,eligible,current:active?.id||null,enabled:!!active&&eligible&&active.id===owner.id};
}
async function replaceShared(tx,providerId,primary,links,body){
  const grants=await tx.providerDashboardGrant.findMany({where:{providerId}});
  const candidates=[];
  for(const g of grants){
    // Only accounts explicitly staged by Best Hospice can be promoted here.
    if(!Array.isArray(g.staffPermissions)||g.staffPermissions.length!==0)continue;
    if(!g.primaryCandidate)continue;
    if(!validEmail(g.email)||roleInbox(g.email))continue;
    const match=links.find(l=>l.providerUser.email===g.email&&l.providerUser.emailVerifiedAt);
    let ready=false;
    if(match&&(await tx.$queryRaw`SELECT to_regclass('"ProviderMfa"') IS NOT NULL AS available`)[0]?.available){
      const [row]=await tx.$queryRaw`SELECT (state->>'version' IS NOT NULL AND
        (state->>'phone' IS NOT NULL OR state->>'secret' IS NOT NULL)) AS ready FROM "ProviderMfa"
        WHERE "userId"=${match.providerUserId}`;
      ready=Boolean(row?.ready);
    }
    candidates.push({id:g.id,email:g.email,version:g.staffVersion,ready,link:match?.id});
  }
  if(!body)return {primary,shared:true,eligible:false,candidates};
  if(body.primary!==primary||body.confirmed!==true||links.some(l=>l.teamManager))
    fail(409,'Review the current office login before continuing.');
  const email=normalize(body.email);
  if(!validEmail(email)||roleInbox(email))fail(400,personalLoginMessage);
  if(body.action==='stage'){
    if(grants.some(g=>g.primaryCandidate))fail(409,'Review the existing candidate before approving someone else.');
    if(links.some(l=>normalize(l.providerUser.email)===email)||grants.some(g=>g.email===email))
      fail(409,'Review this person’s existing access first.');
    const g=await tx.providerDashboardGrant.create({data:{providerId,email,staffPermissions:[],primaryCandidate:true}});
    await audit(tx,'admin_session',providerId,'TEAM_PRIMARY_STAGED',g.id,[]);
    return {ok:true};
  }
  const candidate=candidates.find(c=>c.id===body.id&&c.version===body.version&&c.email===email&&c.link===body.link);
  if(body.action!=='transfer'||!candidate?.ready)fail(409,'Confirm email and two-step sign-in first. Refresh and check the current user.');
  // Retire only the old mailbox's association with this office. Leave referral
  // recipients and the user's memberships at other offices intact.
  const old=links.filter(l=>normalize(l.providerUser.email)===primary);
  if(old.length>1)fail(409,'Multiple matching logins require manual review.');
  if(old.length){
    await tx.providerUserProvider.delete({where:{id:old[0].id}});
    await tx.providerUser.updateMany({where:{id:old[0].providerUserId,activeProviderId:providerId},data:{activeProviderId:null}});
  }
  await tx.providerDashboardGrant.deleteMany({where:{providerId,email:{in:[primary,email]}}});
  await tx.provider.update({where:{id:providerId},data:{providerLoginEmail:email}});
  await tx.providerUserProvider.update({where:{id:candidate.link},data:{teamManager:true}});
  await audit(tx,'admin_session',providerId,'TEAM_PRIMARY_TRANSFERRED',candidate.link,{retiredLink:old[0]?.id||null});
  return {ok:true};
}
async function manage(tx,actor,providerId,method,body,id){
  const user=await tx.providerUser.findUnique({where:{id:actor},select:{activeProviderId:true,email:true}});
  if(!user||user.activeProviderId!==providerId||!(await accessFor(tx,actor)).get(providerId)?.manager)
    fail(403,'Only the designated administrator of the selected location can manage employees.');
  const p=await office(tx,providerId);
  const grants=await tx.providerDashboardGrant.findMany({where:{providerId},orderBy:{createdAt:'asc'}});
  const links=await tx.providerUserProvider.findMany({where:{providerId},select:{id:true,providerUserId:true,providerUser:{select:{email:true}}}});
  const linked=new Map(links.map(l=>[normalize(l.providerUser.email),l]));
  const members=grants.map(g=>({id:g.id,email:g.email,active:linked.has(g.email),version:g.staffVersion,
    permissions:g.staffPermissions,full:g.staffPermissions===null}));
  for(const [email,link] of linked){
    if(email!==user.email&&!members.some(m=>m.email===email))
      members.push({id:link.id,email,active:true,permissions:null,full:true,version:0});
  }
  if(method==='GET')return {name:p.name,city:p.city,state:p.state,primary:user.email,members:members.filter(m=>m.email!==user.email)};
  const adding=method==='POST',removing=method==='DELETE',member=members.find(m=>m.id===id);
  if(!adding&&(!member||member.version!==body.version||member.email!==body.email))
    fail(409,'Access changed. Refresh and review the employee again.');
  const email=adding?normalize(body.email):member.email;
  if(!validEmail(email)||email===user.email)fail(400,'Use a different individual work email.');
  if(!removing&&roleInbox(email))fail(400,personalLoginMessage);
  if(adding&&members.some(m=>m.email===email))fail(409,'This person is already listed. Edit their permissions instead.');
  const permissions=removing?[]:parse(body.permissions);
  const link=linked.get(email);
  let subject=id;
  if(removing){
    if(member.version)await tx.providerDashboardGrant.delete({where:{id}});
    if(link){
      await tx.providerUserProvider.delete({where:{id:link.id}});
      await tx.providerUser.updateMany({where:{id:link.providerUserId,activeProviderId:providerId},data:{activeProviderId:null}});
    }
  }else if(adding||!member.version){
    const g=await tx.providerDashboardGrant.create({data:{providerId,email,staffPermissions:permissions}});
    subject=g.id;
  }else{
    await tx.providerDashboardGrant.update({where:{id},data:{staffPermissions:permissions,staffVersion:{increment:1}}});
  }
  await audit(tx,actor,providerId,removing?'TEAM_REMOVED':adding?'TEAM_APPROVED':'TEAM_CHANGED',subject,permissions);
  return {ok:true};
}
function registerTeam(app,{db,auth,admin}){
  const handler=platform=>async(req,res)=>{
    res.set('Cache-Control','private, no-store');
    if(platform&&!admin(req))return res.status(401).json({error:'Sign in as Best Hospice admin.'});
    if(req.method!=='GET'&&(req.get('X-Team-Access')!=='manage'||(req.get('Sec-Fetch-Site')&&req.get('Sec-Fetch-Site')!=='same-origin')))
      return res.status(403).json({error:'Use the team access page.'});
    try{
      const result=await db.$transaction(tx=>platform?designation(tx,req.params.office,req.method==='GET'?null:req.body||{}):
        manage(tx,req.providerUserId,req.params.office,req.method,req.body||{},req.params.member),{isolationLevel:'Serializable'});
      res.json(result);
    }catch(e){
      if(e.publicStatus)return res.status(e.publicStatus).json({error:e.message});
      if(['P2034','P2002','P2025'].includes(e.code))return res.status(409).json({error:'Team access changed. Reload and check the list.'});
      res.status(503).json({error:'Could not confirm access. Reload before trying again.'});
    }
  };
  const adminUrl='/api/admin/providers/:office/team-admin',url='/api/provider/team/:office';
  app.get(adminUrl,handler(true));app.put(adminUrl,handler(true));
  app.get(url,auth,handler(false));app.post(url,auth,handler(false));
  app.patch(url+'/:member',auth,handler(false));app.delete(url+'/:member',auth,handler(false));
}
module.exports={accessFor,allows,registerTeam};
