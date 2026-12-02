// Offline selection contract. This module has no transport and grants no authority.
// Provider-side attempt correlation is a required future verified server input.
const bad=()=>new Error('Selection unavailable');
const text=(x,max=256)=>typeof x==='string'&&x.length>0&&x.length<=max&&x===x.trim()&&!/[\u0000-\u001f\u007f]/.test(x);
const platforms=new Set(['FACEBOOK','INSTAGRAM','LINKEDIN','YOUTUBE','GOOGLEMYBUSINESS']);
export function projectCandidates(envelope){
 if(envelope?.status!=='SUCCESS'||envelope.http_code!==200)throw bad();
 const d=envelope.data;
 if(!d||!text(d.account_id)||!Array.isArray(d.accounts)||d.accounts.length>500)throw bad();
 const seen=new Set();
 const accounts=d.accounts.map(x=>{
  if(!x||!text(x.id)||!text(x.name,400)||typeof x.is_integrated!=='boolean'||seen.has(x.id))throw bad();
  seen.add(x.id);return {id:x.id,name:x.name,integrated:x.is_integrated};
 });
 if(d.next_page!=null&&d.next_page!==''&&!text(d.next_page,4096))throw bad();
 return {accountId:d.account_id,accounts,hasNext:Boolean(d.next_page)};
}
export function planSelection({attempt,snapshot,selected,now,correlation}){
 // correlation MUST be supplied by an independently verified server adapter,
 // never by a callback URL, browser flag or client-submitted account list.
 if(!attempt||!snapshot||!correlation||!Number.isSafeInteger(now)||!Number.isSafeInteger(attempt.expires)||now>=attempt.expires||attempt.state!=='callback_seen'||!platforms.has(attempt.platform)||!Number.isSafeInteger(attempt.brandId)||attempt.brandId<=0||!text(attempt.id)||!text(attempt.tenant)||!text(attempt.client))throw bad();
 if(correlation.verified!==true||correlation.attemptId!==attempt.id||correlation.tenant!==attempt.tenant||correlation.client!==attempt.client||correlation.brandId!==attempt.brandId||correlation.platform!==attempt.platform||correlation.accountId!==snapshot.accountId||!text(snapshot.accountId))throw bad();
 if(snapshot.attemptId!==attempt.id||snapshot.tenant!==attempt.tenant||snapshot.client!==attempt.client||snapshot.brandId!==attempt.brandId||snapshot.platform!==attempt.platform||!Number.isSafeInteger(snapshot.expires)||now>=snapshot.expires||snapshot.hasNext!==false||!Array.isArray(snapshot.accounts)||snapshot.accounts.length>500||!Array.isArray(selected)||selected.length===0||selected.length>500)throw bad();
 const candidates=new Map();
 for(const a of snapshot.accounts){if(!a||!text(a.id)||typeof a.integrated!=='boolean'||candidates.has(a.id))throw bad();candidates.set(a.id,a)}
 const seen=new Set();
 for(const id of selected){if(!text(id)||seen.has(id)||!candidates.has(id)||candidates.get(id).integrated)throw bad();seen.add(id)}
 return {execute:false,brand_id:attempt.brandId,platform:attempt.platform,account_id:snapshot.accountId,accounts:selected.map(id=>({id}))};
}
