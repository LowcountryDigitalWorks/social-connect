// Candidate only: no routes, deployment configuration or provider transport.
import {createAccessIdentity} from './access-identity.mjs';
import {createHandler} from './http-boundary.mjs';
const fixedError=()=>new Response('{"error":"Unavailable or unauthorized"}',{status:403,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"}});
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const exact=(x,keys)=>object(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const isOrigin=x=>{try{const u=new URL(x);return u.protocol==='https:'&&u.origin===x&&!u.username&&!u.password}catch{return false}};
function config(raw){
 if(typeof raw!=='string'||raw.length>65536)throw Error('config');
 const c=JSON.parse(raw);
 if(!exact(c,['issuer','audience','origin','assignments'])||!isOrigin(c.issuer)||!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(c.issuer)||!isOrigin(c.origin)||typeof c.audience!=='string'||!c.audience||c.audience.length>128||!Array.isArray(c.assignments)||!c.assignments.length||c.assignments.length>100)throw Error('config');
 const seen=new Set();for(const a of c.assignments){if(!exact(a,['subject','tenant','role','enabled'])||!id(a.subject)||!id(a.tenant)||!['agency','customer'].includes(a.role)||typeof a.enabled!=='boolean'||seen.has(a.subject))throw Error('config');seen.add(a.subject)}
 return c;
}
async function readKeys(r){
 if(!r.ok||r.redirected||!r.body||r.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')throw Error('keys');
 const reader=r.body.getReader(),parts=[];let n=0;try{while(true){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>32768){await reader.cancel();throw Error('keys')}parts.push(value)}}finally{reader.releaseLock()}
 const all=new Uint8Array(n);let off=0;for(const p of parts){all.set(p,off);off+=p.byteLength}
 const body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(all));if(!object(body)||!Array.isArray(body.keys)||!body.keys.length||body.keys.length>8)throw Error('keys');
 // Keep only public RSA material, never accept key URLs or a key chosen by the request.
 const seen=new Set();return body.keys.map(k=>{if(!object(k)||!id(k.kid)||seen.has(k.kid)||k.kty!=='RSA'||(k.alg&&k.alg!=='RS256')||(k.use&&k.use!=='sig')||typeof k.n!=='string'||k.n.length>1370||typeof k.e!=='string'||k.e.length>8)throw Error('keys');seen.add(k.kid);return {kid:k.kid,kty:'RSA',alg:'RS256',use:'sig',n:k.n,e:k.e}});
}
const staticRoutes=new Map([
 ['/agency.html',{type:'text/html; charset=utf-8',role:'agency'}],
 ['/connect.html',{type:'text/html; charset=utf-8',role:'customer'}],
 ['/staging.css',{type:'text/css; charset=utf-8'}],
 ['/staging-client.mjs',{type:'text/javascript; charset=utf-8'}],
 ['/staging-ui.mjs',{type:'text/javascript; charset=utf-8'}]
]);
const staticHeaders={'Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cross-Origin-Resource-Policy':'same-origin','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"};
export function createStagingRuntime({fetchKeys=fetch,clock=Date.now,assets=null}={}){
 // Embedded source allowlist; no asset binding, filesystem or dynamic path lookup.
 if(assets!==null&&(!object(assets)||Object.keys(assets).length!==staticRoutes.size||[...staticRoutes].some(([p])=>!Object.hasOwn(assets,p)||typeof assets[p]!=='string'||!assets[p]||assets[p].length>32768)))throw Error('Invalid static assets');
 // Per isolate cache holds only public key bytes. No shared in-flight promise across requests.
 // A cold/failed refresh is deliberately fail-closed; retry after the short cooldown.
 let cache=null,nextAttempt=0,lastIssuer=null;
 async function keys(issuer){
  const now=clock();if(!Number.isSafeInteger(now)||now<0)throw Error('clock');
  if(lastIssuer!==issuer){cache=null;nextAttempt=0;lastIssuer=issuer}
  if(cache&&now>=cache.fetchedAt&&now<cache.expires)return cache.keys;
  if(now<nextAttempt)throw Error('refresh held');nextAttempt=now+5000;
  const url=issuer+'/cdn-cgi/access/certs';const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),5000);
  try{const r=await fetchKeys(url,{method:'GET',redirect:'error',headers:{Accept:'application/json'},signal:controller.signal,cache:'no-store'});if(r.url&&r.url!==url)throw Error('keys');const publicKeys=await readKeys(r);const fetchedAt=clock();if(!Number.isSafeInteger(fetchedAt)||fetchedAt<now||lastIssuer!==issuer)throw Error('clock');cache={keys:publicKeys,fetchedAt,expires:fetchedAt+60000};return publicKeys}
  catch(e){cache=null;throw Error('keys unavailable')}finally{clearTimeout(timer)}
 }
 return {async fetch(request,env){try{
  // No provider secret is read. Explicit staging mode and a rate-limiter binding are mandatory.
  if(env?.SOCIAL_STAGING_MODE!=='synthetic-only'||!env.SOCIAL_DB||typeof env.SOCIAL_RATE_LIMITER?.limit!=='function')return fixedError();
  const c=config(env.SOCIAL_STAGING_CONFIG);
  const u=new URL(request.url);if(u.origin!==c.origin||u.search||u.hash)return fixedError();
  const authenticate=async req=>{
   const jwt=req.headers.get('cf-access-jwt-assertion');if(!jwt||jwt.length>8192||!/^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+$/.test(jwt))return null;
   const keyset=await keys(c.issuer);const verify=createAccessIdentity({...c,keys:keyset,clock,maxAge:900});const principal=await verify(req);if(!principal)return null;
   const decision=await env.SOCIAL_RATE_LIMITER.limit({key:principal.tenant+':'+principal.subject});if(decision?.success!==true)return null;
   return principal;
  };
  if(staticRoutes.has(u.pathname)){
   if(!assets||request.method!=='GET')return fixedError();
   const principal=await authenticate(request),route=staticRoutes.get(u.pathname);
   if(!principal||(route.role&&principal.role!==route.role))return fixedError();
   return new Response(assets[u.pathname],{status:200,headers:{...staticHeaders,'Content-Type':route.type}});
  }
  return await createHandler({db:env.SOCIAL_DB,authenticate,origin:c.origin,clock})(request);
 }catch{return fixedError()}}};
}
export default createStagingRuntime();
