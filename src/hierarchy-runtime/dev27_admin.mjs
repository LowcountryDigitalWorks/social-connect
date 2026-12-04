// Offline candidate. Principal and directory writes are trusted server-only boundaries.
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
const origin=x=>{try{const u=new URL(x);return u.protocol==='https:'&&u.origin===x&&!u.username&&!u.password}catch{return false}};
const principal=p=>p?.verified===true&&p.kind==='human'&&[p.actor,p.subject,p.audience].every(id)&&origin(p.issuer)&&origin(p.origin);
const deny=()=>Error('Unavailable or unauthorized');
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const targetKeys=['id','issuer','subject','role','org','brand','client'];
const target=t=>exact(t,targetKeys)&&[t.id,t.subject,t.org,t.brand].every(id)&&origin(t.issuer)&&((t.role==='brand_admin'&&t.client==='')||(['operator','customer'].includes(t.role)&&id(t.client)));
// Every permission check is part of the same write statement, including directory eligibility.
const scope=`FROM grant_record g JOIN org o ON o.id=g.org JOIN host h ON h.org=o.id JOIN brand b ON b.org=o.id
 WHERE g.id=:actor AND g.subject=:subject AND g.issuer=:issuer AND g.enabled=1 AND o.enabled=1 AND h.enabled=1 AND b.enabled=1 AND h.origin=:origin AND h.issuer=:issuer AND h.audience=:audience AND o.id=:org AND b.id=:brand AND (h.brand='' OR h.brand=b.id)
 AND (g.role='org_admin' OR (g.role='brand_admin' AND g.brand=b.id AND h.brand=b.id AND :role<>'brand_admin'))
 AND (:client='' OR EXISTS(SELECT 1 FROM client c WHERE (c.org,c.brand,c.id)=(o.id,b.id,:client) AND c.enabled=1))
 AND NOT (g.issuer=:target_issuer AND g.subject=:target_subject)
 AND (:event='disable' OR EXISTS(SELECT 1 FROM directory_identity d WHERE (d.issuer,d.subject)=(:target_issuer,:target_subject) AND d.eligible=1))`;
const mutation=`INSERT INTO admin_event(org,brand,client,actor_grant,target_grant,target_issuer,target_subject,target_role,event,generation)
 SELECT o.id,b.id,:client,g.id,:target_id,:target_issuer,:target_subject,:role,:event,:expected+1 ${scope}
 AND ((:event='assign' AND :expected=0) OR (:event IN('enable','disable') AND EXISTS(SELECT 1 FROM grant_record t WHERE (t.id,t.issuer,t.subject,t.role,t.org,t.brand,t.client)=(:target_id,:target_issuer,:target_subject,:role,o.id,b.id,:client) AND t.epoch=:expected AND t.enabled<>(:event='enable')))) RETURNING target_grant,event,generation`;
const logs=`SELECT l.seq,l.brand,l.client,l.event,l.generation,l.actor_grant,l.target_grant FROM admin_event l JOIN org o ON o.id=l.org JOIN brand b ON (b.org,b.id)=(l.org,l.brand) JOIN host h ON h.org=o.id JOIN grant_record g ON g.org=o.id
 WHERE l.seq>:after AND o.enabled=1 AND b.enabled=1 AND h.enabled=1 AND h.origin=:origin AND h.issuer=:issuer AND h.audience=:audience AND g.id=:actor AND g.enabled=1 AND g.issuer=:issuer AND g.subject=:subject AND (h.brand='' OR h.brand=l.brand) AND (g.role='org_admin' OR (g.role='brand_admin' AND h.brand=l.brand AND g.brand=l.brand)) ORDER BY l.seq LIMIT :limit`;
function compile(sql){const names=[];const text=sql.replace(/:([a-z_]+)/g,(_,n)=>{names.push(n);return '?'});if(names.length>100)throw deny();return {text,names}}
const commands=compile(mutation),audit=compile(logs);
export function createAdminStore(db){
 async function run(q,p,fields){try{if(!principal(p))throw deny();const args={actor:p.actor,subject:p.subject,issuer:p.issuer,audience:p.audience,origin:p.origin,...fields};const binds=q.names.map(n=>{if(!Object.hasOwn(args,n)||args[n]===undefined)throw deny();return args[n]});const r=await db.batch([db.prepare(q.text).bind(...binds)]);if(!Array.isArray(r)||r.length!==1||r[0]?.success!==true||!Array.isArray(r[0].results))throw deny();return r[0].results}catch{throw deny()}}
 return {
 async change(p,t,event,expected=0){if(!target(t)||!['assign','enable','disable'].includes(event)||!Number.isSafeInteger(expected)||expected<0||expected>=Number.MAX_SAFE_INTEGER||(event==='assign')!==(expected===0))throw deny();const r=await run(commands,p,{target_id:t.id,target_issuer:t.issuer,target_subject:t.subject,role:t.role,org:t.org,brand:t.brand,client:t.client,event,expected});if(r.length!==1||r[0].target_grant!==t.id||r[0].event!==event||r[0].generation!==expected+1)throw deny();return {id:t.id,event,generation:expected+1}},
 async logs(p,{after=0,limit=100}={}){if(!Number.isSafeInteger(after)||after<0||!Number.isSafeInteger(limit)||limit<1||limit>100)throw deny();const rows=await run(audit,p,{after,limit:limit+1});if(rows.length>limit+1)throw deny();let cursor=after;for(const r of rows){if(!exact(r,['seq','brand','client','event','generation','actor_grant','target_grant'])||!Number.isSafeInteger(r.seq)||r.seq<=cursor||!id(r.brand)||!(r.client===''||id(r.client))||!['assign','enable','disable'].includes(r.event)||!Number.isSafeInteger(r.generation)||r.generation<1||![r.actor_grant,r.target_grant].every(id))throw deny();cursor=r.seq}const page=rows.slice(0,limit);return {events:page,next:rows.length>limit?page.at(-1).seq:null}}
 }
}
