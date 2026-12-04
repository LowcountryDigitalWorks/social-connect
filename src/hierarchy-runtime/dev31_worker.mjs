// Protected synthetic candidate. No deployment, provider transport, or default grants.
import {createIdentity} from './dev30_identity.mjs';
import {createHttp} from './dev30_http.mjs';
import {readScope} from './dev30_read.mjs';
import {createKeySource} from './dev31_keys.mjs';
const routes=Object.freeze({'/dashboard.html':['adminContext','text/html; charset=utf-8'],'/dev30_dashboard.js':['adminContext','text/javascript; charset=utf-8'],'/dashboard.css':['adminContext','text/css; charset=utf-8'],'/customer.html':['customerContext','text/html; charset=utf-8'],'/dev30_customer.js':['customerContext','text/javascript; charset=utf-8'],'/customer.css':['customerContext','text/css; charset=utf-8']});
const base={'Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cross-Origin-Resource-Policy':'same-origin','X-Robots-Tag':'noindex, nofollow','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"};
const deny=()=>new Response('Unavailable or unauthorized',{status:403,headers:{...base,'Content-Type':'text/plain; charset=utf-8'}});
const digest=async x=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(x))),b=>b.toString(16).padStart(2,'0')).join('');
export function createProtectedRuntime({hosts,assets,resolveTarget,fetcher=fetch,clock=Date.now}){
 if(!assets||Object.keys(assets).length!==Object.keys(routes).length||Object.keys(routes).some(k=>!Object.hasOwn(assets,k)||typeof assets[k]!=='string'||!assets[k].length||assets[k].length>32768))throw Error('Invalid assets');
 const safeAssets=Object.freeze({...assets});const origins=hosts.map(h=>h.origin);const getKeys=createKeySource({issuers:[...new Set(hosts.map(h=>h.issuer))],fetcher,clock});const authenticate=createIdentity({hosts,getKeys,clock});
 return {async fetch(req,env){try{if(env?.SOCIAL_STAGING_MODE!=='synthetic-only'||!env.SOCIAL_DB||typeof env.SOCIAL_RATE_LIMITER?.limit!=='function')return deny();const u=new URL(req.url);if(!origins.includes(u.origin)||u.search||u.hash||u.username||u.password)return deny();const db=env.SOCIAL_DB,rateLimiter=env.SOCIAL_RATE_LIMITER;
 if(u.pathname.startsWith('/api/'))return await createHttp({db,origins,authenticate,resolveTarget,rateLimiter,clock:()=>Math.floor(clock()/1000)})(req);
 if(req.method!=='GET'||!Object.hasOwn(routes,u.pathname))return deny();const p=await authenticate(req,u.origin);if(!p)return deny();const [scope,type]=routes[u.pathname];await readScope(db,p,scope,Math.floor(clock()/1000));const rate=await rateLimiter.limit({key:await digest(JSON.stringify([p.issuer,p.subject]))});if(rate?.success!==true)return deny();return new Response(safeAssets[u.pathname],{headers:{...base,'Content-Type':type}});
 }catch{return deny()}}};
}
