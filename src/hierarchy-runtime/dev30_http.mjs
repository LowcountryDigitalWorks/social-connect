// Offline HTTP contract. No default authenticator, trusted directory, or live deployment.
import {readScope} from './dev30_read.mjs';
import {createStore} from './dev26_store.mjs';
import {createAdminStore} from './dev27_admin.mjs';
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
const origin=x=>{try{const u=new URL(x);return u.protocol==='https:'&&u.origin===x&&!u.username&&!u.password}catch{return false}};
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const int=(x,min,max)=>Number.isSafeInteger(x)&&x>=min&&x<=max;
const tokenValid=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
const handle=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x);
const admin=['org_admin','brand_admin'];
const routes=new Map([['/api/admin/grants/change',{roles:admin,keys:['target','event','expected']}],['/api/admin/audit',{roles:admin,keys:['after','limit']}],['/api/admin/invitations/issue',{roles:admin,keys:['brand','client','recipient','ttl']}],['/api/admin/invitations/revoke',{roles:admin,keys:['id']}],['/api/customer/redeem',{roles:['customer'],keys:['invitation']}],['/api/customer/status',{roles:['customer'],keys:['attempt']}] ]);
routes.set('/api/admin/context',{roles:admin,keys:[],read:'adminContext'});
routes.set('/api/customer/context',{roles:['customer'],keys:[],read:'customerContext'});
routes.set('/api/admin/brands',{roles:admin,keys:[],read:'brands'});
routes.set('/api/admin/clients',{roles:admin,keys:[],read:'clients'});
routes.set('/api/admin/grants',{roles:admin,keys:[],read:'grants'});
routes.set('/api/admin/invitations',{roles:admin,keys:[],read:'invitations'});
const headers={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'",'Cross-Origin-Resource-Policy':'same-origin'};
const respond=(code,body)=>new Response(JSON.stringify(body),{status:code,headers});
const deny=()=>respond(403,{error:'Unavailable or unauthorized'});
const bad=()=>respond(400,{error:'Invalid request'});
const invalid=()=>Error('Invalid request');
const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
const randomToken=()=>btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const digest=async x=>hex(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(x))));
// Deliberately accept only flat objects of string or integer values. Detect duplicates after decoding names.
export function parseFlat(s){let i=0;const ws=()=>{while(i<s.length&&/[ \t\r\n]/.test(s[i]))i++};const take=x=>{ws();if(s[i++]!==x)throw invalid()};const str=()=>{ws();const re=/"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;re.lastIndex=i;const m=re.exec(s);if(!m)throw invalid();i=re.lastIndex;return JSON.parse(m[0])};const value=()=>{ws();if(s[i]==='"')return str();const re=/-?(?:0|[1-9][0-9]*)/y;re.lastIndex=i;const m=re.exec(s);if(!m)throw invalid();i=re.lastIndex;const n=Number(m[0]);if(!Number.isSafeInteger(n))throw invalid();return n};const out=Object.create(null);take('{');ws();if(s[i]!=='}'){while(true){const k=str();if(Object.hasOwn(out,k))throw invalid();take(':');out[k]=value();ws();if(s[i]!==',')break;i++;}}take('}');ws();if(i!==s.length)throw invalid();return out}
async function body(req){const ct=req.headers.get('content-type');if(!ct||!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(ct))throw invalid();const length=req.headers.get('content-length');if(length!==null&&(!/^\d+$/.test(length)||Number(length)>4096))throw invalid();const reader=req.body?.getReader();if(!reader)throw invalid();const chunks=[];let n=0;try{while(true){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>4096){await reader.cancel();throw invalid()}chunks.push(value)}}finally{reader.releaseLock()}if(length!==null&&Number(length)!==n)throw invalid();const bytes=new Uint8Array(n);let pos=0;for(const c of chunks){bytes.set(c,pos);pos+=c.byteLength}return parseFlat(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}
// Recheck current grant, host and scope before any route, including read-only audit.
const activeSQL=`SELECT g.role FROM grant_record g JOIN org o ON o.id=g.org JOIN host h ON h.org=o.id WHERE g.id=? AND g.subject=? AND g.issuer=? AND h.origin=? AND h.audience=? AND h.issuer=g.issuer AND g.enabled=1 AND o.enabled=1 AND h.enabled=1 AND ((g.role='org_admin' AND (h.brand='' OR EXISTS(SELECT 1 FROM brand b WHERE b.org=o.id AND b.id=h.brand AND b.enabled=1))) OR (g.role='brand_admin' AND g.brand=h.brand AND EXISTS(SELECT 1 FROM brand b WHERE b.org=o.id AND b.id=g.brand AND b.enabled=1)) OR (g.role='customer' AND g.brand=h.brand AND EXISTS(SELECT 1 FROM brand b JOIN client c ON c.org=b.org AND c.brand=b.id WHERE b.org=o.id AND b.id=g.brand AND c.id=g.client AND b.enabled=1 AND c.enabled=1)))`;
export function createHttp({db,origins,authenticate,resolveTarget,rateLimiter,clock=()=>Math.floor(Date.now()/1000)}){
 if(!db||!Array.isArray(origins)||!origins.length||origins.length>100||!origins.every(origin)||new Set(origins).size!==origins.length||typeof authenticate!=='function'||typeof resolveTarget!=='function'||typeof rateLimiter?.limit!=='function'||typeof clock!=='function')throw invalid();
 const allowed=new Set(origins),inv=createStore(db),adm=createAdminStore(db);
 return async req=>{try{
  const u=new URL(req.url);if(!allowed.has(u.origin)||u.search||u.hash||u.username||u.password)return deny();const route=routes.get(u.pathname);if(!route)return respond(404,{error:'Not found'});if(req.method!=='POST')return respond(405,{error:'Method not allowed'});if(req.headers.get('origin')!==u.origin||req.headers.get('sec-fetch-site')!=='same-origin')return deny();
  // Adapter must verify signature/session and resolve a single selected grant server-side; never trust request role or identity headers.
  const p=await authenticate(req,u.origin);if(!p||p.verified!==true||p.kind!=='human'||p.origin!==u.origin||!origin(p.issuer)||![p.actor,p.subject,p.audience].every(id))return deny();
  const r=await db.batch([db.prepare(activeSQL).bind(p.actor,p.subject,p.issuer,p.origin,p.audience)]);if(!Array.isArray(r)||r.length!==1||r[0]?.success!==true||!Array.isArray(r[0].results)||r[0].results.length!==1||!exact(r[0].results[0],['role'])||!route.roles.includes(r[0].results[0].role))return deny();
  const rate=await rateLimiter.limit({key:await digest(JSON.stringify([p.issuer,p.subject]))});if(rate?.success!==true)return respond(429,{error:'Unavailable or unauthorized'});
  let b;try{b=await body(req)}catch{return bad()}if(!exact(b,route.keys))return bad();const now=clock();if(!int(now,0,Number.MAX_SAFE_INTEGER-900))return deny();
  if(route.read)return respond(200,await readScope(db,p,route.read,now));
  switch(u.pathname){
   case '/api/admin/grants/change':{if(!id(b.target)||!['assign','enable','disable'].includes(b.event)||!int(b.expected,0,Number.MAX_SAFE_INTEGER-1)||(b.event==='assign')!==(b.expected===0))return bad();const t=await resolveTarget(p,b.target,b.event);if(!t||t.id!==b.target)return deny();return respond(200,await adm.change(p,t,b.event,b.expected));}
   case '/api/admin/audit':{if(!int(b.after,0,Number.MAX_SAFE_INTEGER)||!int(b.limit,1,100))return bad();return respond(200,await readScope(db,p,'audit',now,b));}
   case '/api/admin/invitations/issue':{if(![b.brand,b.client,b.recipient].every(id)||!int(b.ttl,1,900))return bad();const code=randomToken(),management_id=hex(crypto.getRandomValues(new Uint8Array(16)));const result=await inv.issue(p,{...b,digest:await digest(code),management_id,now});return respond(201,{...result,invitation:code,mode:'synthetic-only'});}
   case '/api/admin/invitations/revoke':{if(!handle(b.id))return bad();return respond(200,await inv.revoke(p,{management_id:b.id}));}
   case '/api/customer/redeem':{if(!tokenValid(b.invitation))return bad();const attempt=randomToken();const result=await inv.redeem(p,{digest:await digest(b.invitation),attempt:await digest(attempt),now});return respond(200,{...result,attempt});}
   case '/api/customer/status':{if(!tokenValid(b.attempt))return bad();return respond(200,await inv.status(p,{attempt:await digest(b.attempt),now}));}
   default:return deny();
  }
 }catch{return deny()}};
}
