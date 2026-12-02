// Offline, read-only reconciliation. Inputs must come from trusted server-side
// configuration and independently scoped ClientHub reads, never the browser.
// A project membership is NOT permission to use a Brand2Social brand.
const id=x=>Number.isSafeInteger(x)&&x>0;
const key=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
const fail=()=>{throw new Error('Mapping unavailable');};
const bounded=x=>Array.isArray(x)&&x.length<=500;
function unique(rows,field){if(!bounded(rows))fail();const map=new Map();for(const r of rows){if(!r||!id(r[field])||map.has(r[field]))fail();map.set(r[field],r)}return map}
export function reconcileClientHub({organizationId, mappings, clients, projects, users, memberships, observedAt, now, maxAge=300000}){
 if(!id(organizationId)||!bounded(mappings)||!bounded(memberships)||!Number.isSafeInteger(now)||!Number.isSafeInteger(observedAt)||observedAt<0||now<observedAt||!Number.isSafeInteger(maxAge)||maxAge<1000||maxAge>900000||now-observedAt>maxAge)fail();
 const C=unique(clients,'id'),P=unique(projects,'id'),U=unique(users,'id');
 // Reject ambiguous snapshots and cross-organization records, even if unrelated.
 for(const rows of [C,P,U])for(const r of rows.values())if(r.organization_id!==organizationId)fail();
 const M=new Map();for(const m of memberships){if(!m||!id(m.project?.id)||!id(m.project?.client_id)||M.has(m.project.id)||!bounded(m.people))fail();M.set(m.project.id,{client:m.project.client_id,people:unique(m.people,'id')})}
 const seen=new Set(),brands=new Set(),clientProjects=new Set(),out=[];
 for(const x of mappings){
  if(!x||![x.tenant,x.client,x.operatorSubject,x.recipientSubject].every(key)||![x.clientId,x.projectId,x.consultantId,x.brandId].every(id)||typeof x.enabled!=='boolean'||x.operatorSubject===x.recipientSubject)fail();
  const scoped=x.tenant+'\0'+x.client;if(seen.has(scoped)||brands.has(x.brandId)||clientProjects.has(x.projectId))fail();seen.add(scoped);brands.add(x.brandId);clientProjects.add(x.projectId);
  const c=C.get(x.clientId),p=P.get(x.projectId),u=U.get(x.consultantId),m=M.get(x.projectId),person=m?.people.get(x.consultantId);
  let reason='eligible_for_review';
  if(!x.enabled)reason='disabled';
  else if(!c||!p||p.client_id!==x.clientId||!m||m.client!==x.clientId)reason='client_project_unverified';
  else if(!u||u.role!=='consultant'||u.super_admin!==false||u.client_id!==null||u.project_access!=='selected'||!bounded(u.projects)||!person||person.role!=='consultant'||person.access_type!=='selected'||person.project_access!=='selected')reason='consultant_scope_unverified';
  else {
   const selected=unique(u.projects,'id');const up=selected.get(x.projectId);
   if(!up||up.client_id!==x.clientId||person.selected_project_count!==selected.size)reason='membership_unverified';
   // Verify every granted project is explicitly in this operator's allowed mapping list.
   else {const allowed=new Map(mappings.filter(z=>z.enabled===true&&z.tenant===x.tenant&&z.consultantId===x.consultantId&&z.operatorSubject===x.operatorSubject).map(z=>[z.projectId,z.clientId]));if([...selected.values()].some(z=>allowed.get(z.id)!==z.client_id))reason='unexpected_project_access';}
  }
  out.push({tenant:x.tenant,client:x.client,status:reason,execute:false,verifiedBrand:false,canIntegrate:false});
 }
 return {mode:'read_only_review',observedAt,proposals:out};
}
