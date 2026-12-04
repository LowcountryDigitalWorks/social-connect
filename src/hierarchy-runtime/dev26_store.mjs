// Candidate storage adapter only. Requires trusted server-verified identity; never expose as HTTP API.
import {queries} from './dev26_queries.mjs';
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const handle=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x);
const time=x=>Number.isSafeInteger(x)&&x>=0&&x<=Number.MAX_SAFE_INTEGER-900;
const origin=x=>{try{const u=new URL(x);return u.protocol==='https:'&&u.origin===x&&!u.username&&!u.password}catch{return false}};
function principal(p){return p&&p.verified===true&&p.kind==='human'&&id(p.actor)&&id(p.subject)&&id(p.audience)&&origin(p.issuer)&&origin(p.origin)}
function denied(){return new Error('Unavailable or unauthorized')}
// Only compile fixed, reviewed SQL. Repeated named placeholders become anonymous positional binds.
const compiled=Object.fromEntries(Object.entries(queries).map(([k,sql])=>{const names=[];const text=sql.replace(/:([A-Za-z_][A-Za-z0-9_]*)/g,(_,name)=>{names.push(name);return '?'});if(names.length>100)throw Error('Too many binds');return [k,{text,names}]}));
export function createStore(db){
 async function execute(name,p,fields){try{
  if(!principal(p))throw denied();const args={actor:p.actor,subject:p.subject,audience:p.audience,issuer:p.issuer,origin:p.origin,...fields};
  const q=compiled[name];const values=q.names.map(k=>{if(!Object.hasOwn(args,k)||args[k]===undefined)throw denied();return args[k]});
  const batch=await db.batch([db.prepare(q.text).bind(...values)]);
  if(!Array.isArray(batch)||batch.length!==1||batch[0]?.success!==true||!Array.isArray(batch[0].results)||batch[0].results.length!==1)throw denied();return batch[0].results[0];
 }catch{throw denied()}}
 return {
  async issue(p,{brand,client,recipient,digest,management_id,now,ttl}){if(![brand,client,recipient].every(id)||!hash(digest)||!handle(management_id)||!time(now)||!Number.isSafeInteger(ttl)||ttl<1||ttl>900)throw denied();const r=await execute('issue',p,{brand,client,recipient,digest,management_id,now,expiry:now+ttl});if(r.management_id!==management_id||r.expiry!==now+ttl)throw denied();return {id:management_id,expiry:r.expiry}},
  async redeem(p,{digest,attempt,now}){if(!hash(digest)||!hash(attempt)||digest===attempt||!time(now))throw denied();const r=await execute('redeem',p,{digest,attempt,now});if(r.state!=='redeemed')throw denied();return {status:r.state,verified:false,canIntegrate:false}},
  async status(p,{attempt,now}){if(!hash(attempt)||!time(now))throw denied();const r=await execute('status',p,{attempt,now});if(r.state!=='redeemed')throw denied();return {status:r.state,verified:false,canIntegrate:false}},
  async revoke(p,{management_id}){if(!handle(management_id))throw denied();const r=await execute('revoke',p,{management_id});if(r.state!=='revoked')throw denied();return {status:r.state}}
 }
}
