// Staging-only Access verifier candidate. No network or default identity grants.
// Public keys and subject assignments must be supplied by trusted server configuration.
const bytes=s=>{if(typeof s!=='string'||!s.length||!/^[A-Za-z0-9_-]+$/.test(s)||s.length%4===1)throw Error('Invalid');const a=atob(s.replaceAll('-','+').replaceAll('_','/'));const b=Uint8Array.from(a,c=>c.charCodeAt(0));if(btoa(a).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')!==s)throw Error('Invalid');return b};
const json=s=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes(s)));
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
export function createAccessIdentity({issuer,audience,keys,assignments,clock=Date.now,maxAge=3600}){
 const u=new URL(issuer);if(u.protocol!=='https:'||u.origin!==issuer||!u.hostname.endsWith('.cloudflareaccess.com')||typeof audience!=='string'||!audience||!Array.isArray(keys)||!Array.isArray(assignments)||!Number.isSafeInteger(maxAge)||maxAge<60||maxAge>86400)throw Error('Invalid trusted configuration');
 const trustedKeys=new Map();for(const k of keys){if(!k||typeof k.kid!=='string'||!k.kid||k.kty!=='RSA'||(k.alg&&k.alg!=='RS256')||(k.use&&k.use!=='sig')||trustedKeys.has(k.kid))throw Error('Invalid key set');const n=bytes(k.n);if(n.length<256||n.length>1024)throw Error('Invalid key size');trustedKeys.set(k.kid,{kty:'RSA',n:k.n,e:k.e,alg:'RS256',ext:true})}
 const trustedSubjects=new Map();for(const a of assignments){if(!a||!id(a.subject)||!id(a.tenant)||!['agency','customer'].includes(a.role)||trustedSubjects.has(a.subject)||typeof a.enabled!=='boolean')throw Error('Invalid subject assignment');trustedSubjects.set(a.subject,{tenant:a.tenant,subject:a.subject,role:a.role,enabled:a.enabled})}
 return async request=>{try{
  const jwt=request.headers.get('cf-access-jwt-assertion');if(!jwt||jwt.length>8192)return null;const parts=jwt.split('.');if(parts.length!==3)return null;const h=json(parts[0]);if(h?.alg!=='RS256'||typeof h.kid!=='string'||h.crit!==undefined||h.jku!==undefined||h.jwk!==undefined||h.x5u!==undefined)return null;
  const jwk=trustedKeys.get(h.kid);if(!jwk)return null;const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,bytes(parts[2]),new TextEncoder().encode(parts[0]+'.'+parts[1])))return null;
  const p=json(parts[1]),now=Math.floor(clock()/1000);if(!Number.isSafeInteger(now)||p?.iss!==issuer||!Array.isArray(p.aud)||!p.aud.every(x=>typeof x==='string')||!p.aud.includes(audience)||!id(p.sub)||!Number.isSafeInteger(p.iat)||!Number.isSafeInteger(p.exp)||p.iat>now||p.exp<=now||p.exp<=p.iat||p.exp-p.iat>maxAge||now-p.iat>maxAge||(p.nbf!==undefined&&(!Number.isSafeInteger(p.nbf)||p.nbf>now)))return null;
  const a=trustedSubjects.get(p.sub);if(!a?.enabled)return null;return {tenant:a.tenant,subject:a.subject,role:a.role,verified:true};
 }catch{return null}};
}
