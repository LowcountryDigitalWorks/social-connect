// Browser transport for the staging contract. No provider calls, identity assertion, or token persistence.
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
const token=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
export const platforms=Object.freeze(['FACEBOOK','INSTAGRAM','LINKEDIN','YOUTUBE','GOOGLEMYBUSINESS']);
const platform=x=>platforms.includes(x);
const exact=(x,k)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===k.length&&k.every(y=>Object.hasOwn(x,y));
const fail=()=>new Error('Request unavailable. Check access and try again.');
const invalid=()=>new Error('Invalid selection or code.');
const millis=x=>Number.isSafeInteger(x)&&x>0;
const status=x=>['started','callback_seen','expired','cancelled'].includes(x);
export function createStagingClient({fetcher=globalThis.fetch}={}){
 async function request(path,method,body,code,validate){
  const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),12000);
  try{
   const opts={method,signal:controller.signal,credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',headers:{Accept:'application/json'}};
   if(method==='POST'){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body)}
   const r=await fetcher(path,opts);
   if(r.status!==code||r.redirected||r.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json'||!r.body)throw fail();
   const reader=r.body.getReader(),parts=[];let n=0;
   try{while(true){const {value,done}=await reader.read();if(done)break;n+=value.byteLength;if(n>32768){await reader.cancel();throw fail()}parts.push(value)}}finally{reader.releaseLock()}
   const bytes=new Uint8Array(n);let off=0;for(const part of parts){bytes.set(part,off);off+=part.byteLength}
   const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
   if(!validate(data))throw fail();return data;
  }catch{throw fail()}finally{clearTimeout(timer)}
 }
 const select=(client,p)=>{if(!id(client)||!platform(p))throw invalid();return {client,platform:p}};
 return Object.freeze({
  clients:()=>request('/api/agency/clients','GET',null,200,x=>exact(x,['clients','truncated'])&&typeof x.truncated==='boolean'&&Array.isArray(x.clients)&&x.clients.length<=100&&x.clients.every(v=>exact(v,['id'])&&id(v.id))&&new Set(x.clients.map(v=>v.id)).size===x.clients.length),
  issue:(client,p)=>request('/api/agency/invitations','POST',select(client,p),201,x=>exact(x,['invitation','expires','mode'])&&token(x.invitation)&&millis(x.expires)&&x.mode==='staging_only'),
  cancel:(client,p)=>request('/api/agency/revoke','POST',select(client,p),200,x=>exact(x,['status'])&&x.status==='revocation_processed'),
  redeem:invitation=>{if(!token(invitation))throw invalid();return request('/api/customer/redeem','POST',{invitation},200,x=>exact(x,['attempt','client','platform','status','verified','canIntegrate'])&&token(x.attempt)&&id(x.client)&&platform(x.platform)&&x.status==='started'&&x.verified===false&&x.canIntegrate===false)},
  status:attempt=>{if(!token(attempt))throw invalid();return request('/api/customer/status','POST',{attempt},200,x=>exact(x,['client','platform','status','verified','canIntegrate'])&&id(x.client)&&platform(x.platform)&&status(x.status)&&x.verified===false&&x.canIntegrate===false)}
 });
}
