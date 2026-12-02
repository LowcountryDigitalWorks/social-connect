// Source-only D1 migration candidate. Authenticated subject IDs must come from a trusted server identity provider, never HTTP input.
export const schema = `CREATE TABLE IF NOT EXISTS assignments (
 tenant TEXT NOT NULL, client TEXT NOT NULL, brand INTEGER NOT NULL UNIQUE,
 operator TEXT NOT NULL, recipient TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 PRIMARY KEY(tenant,client));
CREATE TABLE IF NOT EXISTS connections (
 invite_hash TEXT PRIMARY KEY, callback_hash TEXT UNIQUE, tenant TEXT NOT NULL, client TEXT NOT NULL,
 brand INTEGER NOT NULL, operator TEXT NOT NULL, recipient TEXT NOT NULL, platform TEXT NOT NULL,
 expires INTEGER NOT NULL, attempt_expires INTEGER, state TEXT NOT NULL CHECK(state IN ('invited','started','callback_seen','expired','cancelled')));
CREATE UNIQUE INDEX IF NOT EXISTS one_active ON connections(brand,platform) WHERE state IN ('started','callback_seen');`;
const match = `EXISTS (SELECT 1 FROM assignments a WHERE a.tenant=connections.tenant AND a.client=connections.client AND a.brand=connections.brand AND a.operator=connections.operator AND a.recipient=connections.recipient AND a.enabled=1)`;
export const sql = {
 issue: `INSERT INTO connections(invite_hash,tenant,client,brand,operator,recipient,platform,expires,state) SELECT ?,tenant,client,brand,operator,recipient,?,?,'invited' FROM assignments WHERE tenant=? AND client=? AND operator=? AND enabled=1`,
 expire: `UPDATE connections SET state='expired' WHERE state IN ('started','callback_seen') AND attempt_expires<=? AND EXISTS (SELECT 1 FROM connections i JOIN assignments a ON a.tenant=i.tenant AND a.client=i.client AND a.brand=i.brand AND a.operator=i.operator AND a.recipient=i.recipient AND a.enabled=1 WHERE i.invite_hash=? AND i.tenant=? AND i.recipient=? AND i.state='invited' AND i.expires>? AND i.tenant=connections.tenant AND i.client=connections.client AND i.brand=connections.brand AND i.platform=connections.platform)`,
 redeem: `UPDATE connections SET callback_hash=?,attempt_expires=?,state='started' WHERE invite_hash=? AND tenant=? AND recipient=? AND state='invited' AND expires>? AND ${match} AND NOT EXISTS (SELECT 1 FROM connections x WHERE x.brand=connections.brand AND x.platform=connections.platform AND x.state IN ('started','callback_seen')) RETURNING tenant,client,brand,platform`,
 observe: `UPDATE connections SET state='callback_seen' WHERE callback_hash=? AND tenant=? AND recipient=? AND state='started' AND attempt_expires>? AND ${match} RETURNING state`,
 cancel: `UPDATE connections SET state='cancelled' WHERE tenant=? AND client=? AND operator=? AND platform=? AND state IN ('invited','started','callback_seen') AND ${match}`
};
const denied=()=>new Error('Unavailable or unauthorized');
const id=x=>typeof x==='string'&&x.length>0&&x.length<=256&&!/[\x00-\x1f\x7f]/.test(x);
const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const platform=x=>['FACEBOOK','INSTAGRAM','LINKEDIN','YOUTUBE','GOOGLEMYBUSINESS'].includes(x);
const time=x=>Number.isSafeInteger(x)&&x>=0&&x<Number.MAX_SAFE_INTEGER-3600000;
export function createD1Sessions(db){
 const bind=(q,...args)=>db.prepare(q).bind(...args);
 async function batch(stmts){try{const r=await db.batch(stmts);if(!Array.isArray(r)||r.length!==stmts.length||r.some(x=>x.success!==true))throw denied();return r}catch{throw denied()}}
 return {
 async issue({hash: h,tenant,client,operator,platform:p,now,ttl=900000}){if(!hash(h)||![tenant,client,operator].every(id)||!platform(p)||!time(now)||!Number.isSafeInteger(ttl)||ttl<1000||ttl>3600000)throw denied();const [r]=await batch([bind(sql.issue,h,p,now+ttl,tenant,client,operator)]);if(r.meta?.changes!==1)throw denied();return {issued:true}},
 async redeem({inviteHash,callbackHash,tenant,recipient,now}){if(!hash(inviteHash)||!hash(callbackHash)||inviteHash===callbackHash||![tenant,recipient].every(id)||!time(now))throw denied();const [,r]=await batch([bind(sql.expire,now,inviteHash,tenant,recipient,now),bind(sql.redeem,callbackHash,now+900000,inviteHash,tenant,recipient,now)]);if(r.results?.length!==1)throw denied();return {...r.results[0],verified:false,canIntegrate:false}},
 async observe({callbackHash,tenant,recipient,now}){if(!hash(callbackHash)||![tenant,recipient].every(id)||!time(now))throw denied();const [r]=await batch([bind(sql.observe,callbackHash,tenant,recipient,now)]);if(r.results?.length!==1)throw denied();return {state:'callback_seen',verified:false,canIntegrate:false}},
 async cancel({tenant,client,operator,platform:p}){if(![tenant,client,operator].every(id)||!platform(p))throw denied();const [r]=await batch([bind(sql.cancel,tenant,client,operator,p)]);return {cancelled:r.meta?.changes??0}}
 };
}
