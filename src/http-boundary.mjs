// Offline HTTP boundary candidate. No default identity, provider transport or live route.
// authenticate(request) MUST be supplied by a separately qualified server identity adapter.
import {createD1Sessions} from './d1-session.mjs';
const tokenValid=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
const allowed=new Set(['FACEBOOK','INSTAGRAM','LINKEDIN','YOUTUBE','GOOGLEMYBUSINESS']);
const headers={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'",'Cross-Origin-Resource-Policy':'same-origin'};
const respond=(status,body)=>new Response(JSON.stringify(body),{status,headers});
const denied=()=>respond(403,{error:'Unavailable or unauthorized'});
const bad=()=>respond(400,{error:'Invalid request'});
const hash=async t=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(t))),b=>b.toString(16).padStart(2,'0')).join('');
const token=()=>{const bytes=crypto.getRandomValues(new Uint8Array(32));return btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')};
const exact=(obj,keys)=>obj!==null&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));
async function readJSON(request){
 if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')throw Error('format');
 const length=request.headers.get('content-length');if(length!==null&&(!/^\d+$/.test(length)||Number(length)>4096))throw Error('size');
 const reader=request.body?.getReader();if(!reader)throw Error('body');let parts=[],n=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>4096){await reader.cancel();throw Error('size')}parts.push(value)}}finally{reader.releaseLock()}
 const bytes=new Uint8Array(n);let offset=0;for(const p of parts){bytes.set(p,offset);offset+=p.byteLength}return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
}
const routes=new Map([['/api/agency/clients',['GET','agency']],['/api/agency/invitations',['POST','agency']],['/api/agency/revoke',['POST','agency']],['/api/customer/redeem',['POST','customer']],['/api/customer/observe',['POST','customer']],['/api/customer/status',['POST','customer']]]);
const statusSQL=`SELECT c.client,c.platform,c.state,c.expires,c.attempt_expires FROM connections c JOIN assignments a ON a.tenant=c.tenant AND a.client=c.client AND a.brand=c.brand AND a.operator=c.operator AND a.recipient=c.recipient AND a.enabled=1 WHERE c.callback_hash=? AND c.tenant=? AND c.recipient=?`;
const clientSQL=`SELECT a.client FROM assignments a WHERE a.tenant=? AND a.operator=? AND a.enabled=1 ORDER BY a.client LIMIT 101`;
export function createHandler({db,authenticate,origin,clock=Date.now}){
 const url=new URL(origin);if(url.protocol!=='https:'||url.origin!==origin||url.username||url.password)throw Error('Invalid configured origin');
 if(typeof authenticate!=='function'||!db)throw Error('Missing trusted identity adapter or storage');
 const sessions=createD1Sessions(db);
 async function query(sql,...args){const r=await db.batch([db.prepare(sql).bind(...args)]);if(r.length!==1||r[0].success!==true||!Array.isArray(r[0].results))throw Error('Unavailable');return r[0].results}
 return async request=>{
  try{
   const u=new URL(request.url);if(u.origin!==origin||u.search||u.hash)return bad();const route=routes.get(u.pathname);if(!route)return respond(404,{error:'Not found'});
   if(request.method!==route[0])return respond(405,{error:'Method not allowed'});
   // A same-origin check is necessary but not sufficient: identity adapter must verify session and CSRF policy.
   if(request.method==='POST'&&request.headers.get('origin')!==origin)return denied();
   if(request.headers.get('sec-fetch-site')&&request.headers.get('sec-fetch-site')!=='same-origin')return denied();
   let principal;try{principal=await authenticate(request)}catch{return denied()}
   if(!principal||principal.role!==route[1]||!id(principal.tenant)||!id(principal.subject)||principal.verified!==true)return denied();
   const {tenant,subject}=principal;const now=clock();if(!Number.isSafeInteger(now)||now<0)return denied();
   if(u.pathname==='/api/agency/clients'){
    const rows=await query(clientSQL,tenant,subject);return respond(200,{clients:rows.slice(0,100).map(x=>({id:x.client})),truncated:rows.length>100});
   }
   let body;try{body=await readJSON(request)}catch{return bad()}
   if(u.pathname==='/api/agency/invitations'||u.pathname==='/api/agency/revoke'){
    if(!exact(body,['client','platform'])||!id(body.client)||!allowed.has(body.platform))return bad();
    if(u.pathname.endsWith('/revoke')){await sessions.cancel({tenant,client:body.client,operator:subject,platform:body.platform});return respond(200,{status:'revocation_processed'})}
    const invitation=token();await sessions.issue({hash:await hash(invitation),tenant,client:body.client,operator:subject,platform:body.platform,now});
    return respond(201,{invitation,expires:now+900000,mode:'staging_only'});
   }
   if(u.pathname==='/api/customer/redeem'){
    if(!exact(body,['invitation'])||!tokenValid(body.invitation))return bad();const attempt=token();
    const r=await sessions.redeem({inviteHash:await hash(body.invitation),callbackHash:await hash(attempt),tenant,recipient:subject,now});
    return respond(200,{attempt,client:r.client,platform:r.platform,status:'started',verified:false,canIntegrate:false});
   }
   if(!exact(body,['attempt'])||!tokenValid(body.attempt))return bad();const callbackHash=await hash(body.attempt);
   // Observation only: a browser can never assert successful provider authorization.
   if(u.pathname==='/api/customer/observe'){await sessions.observe({callbackHash,tenant,recipient:subject,now});return respond(200,{status:'callback_seen',verified:false,canIntegrate:false})}
   const rows=await query(statusSQL,callbackHash,tenant,subject);if(rows.length!==1)return denied();const row=rows[0];
   const status=['started','callback_seen'].includes(row.state)&&row.attempt_expires<=now?'expired':row.state;
   return respond(200,{client:row.client,platform:row.platform,status,verified:false,canIntegrate:false});
  }catch{return denied()}
 };
}
