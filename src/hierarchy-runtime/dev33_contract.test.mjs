import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {authorizeHierarchy} from '../hierarchy-auth.mjs';
import {readScope} from './dev30_read.mjs';
import {createStore} from './dev26_store.mjs';
const I='https://identity.example.test', now=1000;
const nullable=x=>x===''?null:x;
function setup(t){
 const db=new DatabaseSync(':memory:',{enableForeignKeyConstraints:true});t.after(()=>db.close());
 for(const f of ['dev26_schema.sql','dev26_fixture.sql','dev27_admin_schema.sql'])db.exec(readFileSync(new URL(f,import.meta.url),'utf8'));
 const all=sql=>db.prepare(sql).all();
 const snapshot=()=>({
  organizations:all('SELECT id AS org,enabled FROM org').map(x=>({...x,enabled:!!x.enabled})),
  brands:all('SELECT org,id AS brand,enabled FROM brand').map(x=>({...x,enabled:!!x.enabled})),
  clients:all('SELECT org,brand,id AS client,enabled FROM client').map(x=>({...x,enabled:!!x.enabled})),
  hosts:all('SELECT origin,issuer,audience,org,brand,enabled FROM host').map(x=>({...x,brand:nullable(x.brand),enabled:!!x.enabled})),
  grants:all('SELECT issuer,subject,role,org,brand,client,enabled FROM grant_record').map(x=>({...x,brand:nullable(x.brand),client:nullable(x.client),enabled:!!x.enabled}))
 });
 const binding={prepare(sql){return{bind(...values){return{sql,values}}}},async batch(stmts){db.exec('BEGIN IMMEDIATE');try{const r=stmts.map(({sql,values})=>({success:true,results:db.prepare(sql).all(...values)}));db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}}};
 const principal=(g,h)=>({issuer:g.issuer,subject:g.subject,audience:h.audience,kind:'human',verified:true,actor:g.id,origin:h.origin});
 const oracle=(s,p,h,b,c,a)=>authorizeHierarchy(s,{issuer:p.issuer,subject:p.subject,audience:p.audience,kind:p.kind,verified:p.verified},{origin:h.origin,org:h.org,brand:b,client:c,action:a});
 return {db,binding,snapshot,principal,oracle,all};
}
async function result(fn){try{return {ok:true,value:await fn()}}catch{return {ok:false}}}
test('read differential: every returned client and brand is permitted by mapped DEV20 action',async t=>{
 const e=setup(t);let checks=0,denied=0,rows=0;
 for(const g of e.all('SELECT * FROM grant_record'))for(const h of e.all('SELECT * FROM host')){
  const p=e.principal(g,h),s=e.snapshot();
  const clients=await result(()=>readScope(e.binding,p,'clients',now));
  if(!clients.ok)denied++;else for(const c of clients.value.clients){assert.equal(e.oracle(s,p,h,c.brand,c.client,'view_client'),true,JSON.stringify({g:g.id,h:h.origin,c}));rows++}
  const brands=await result(()=>readScope(e.binding,p,'brands',now));
  if(brands.ok)for(const b of brands.value.brands){const allowed=h.brand===''?e.oracle(s,p,h,null,null,'list_brands'):b.id===h.brand&&e.oracle(s,p,h,b.id,null,'list_clients');assert.equal(allowed,true);rows++}
  const context=await result(()=>readScope(e.binding,p,'customerContext',now));
  if(context.ok){const c=context.value;assert.equal(e.oracle(s,p,h,c.brand,c.client,'view_client'),true);rows++}
  checks+=3;
 }
 assert.equal(checks,96);assert.ok(rows>0&&denied>0);console.log('READ_MATRIX',checks,'authorized rows',rows,'denied client reads',denied);
});
test('invitation differential: successful writes must be DEV20 allowed; operator remains denied',async t=>{
 const e=setup(t);const store=createStore(e.binding);let cases=0,allowed=0,narrower=0;
 for(const g of e.all('SELECT * FROM grant_record'))for(const h of e.all('SELECT * FROM host'))for(const r of e.all("SELECT * FROM grant_record WHERE role='customer'")){
  const p=e.principal(g,h),s=e.snapshot();const n=++cases;const id=n.toString(16).padStart(32,'0'),digest=n.toString(16).padStart(64,'0');
  const expected=e.oracle(s,p,h,r.brand,r.client,'invite_customer');
  const actual=await result(()=>store.issue(p,{brand:r.brand,client:r.client,recipient:r.id,digest,management_id:id,now,ttl:90}));
  if(actual.ok){assert.equal(expected,true,JSON.stringify({g:g.id,h:h.origin,r:r.id}));assert.equal(r.org,h.org);allowed++;
   const revoked=await result(()=>store.revoke(p,{management_id:id}));assert.equal(revoked.ok,true);assert.equal(e.oracle(s,p,h,r.brand,r.client,'revoke_invitation'),true);
  }else if(expected)narrower++;
 }
 assert.equal(cases,128);assert.ok(allowed>0&&narrower>0);console.log('INVITE_MATRIX',cases,'issued/revoked',allowed,'narrower denies',narrower);
});
test('explicit selected-grant narrowing and operator deny are intentional, not equivalence',async t=>{
 const e=setup(t),store=createStore(e.binding);const h=e.all("SELECT * FROM host WHERE brand='a' AND org='o'")[0],g=e.all("SELECT * FROM grant_record WHERE id='op'")[0],p=e.principal(g,h);
 assert.equal(e.oracle(e.snapshot(),p,h,'a','c','invite_customer'),true);
 assert.equal((await result(()=>store.issue(p,{brand:'a',client:'c',recipient:'cust',digest:'a'.repeat(64),management_id:'a'.repeat(32),now,ttl:90}))).ok,false);
 const parent=e.all("SELECT * FROM grant_record WHERE id='alt'")[0],selected=e.principal(parent,h);e.db.exec("UPDATE grant_record SET enabled=0,epoch=2 WHERE id='alt'");
 assert.equal(e.oracle(e.snapshot(),selected,h,'a','c','view_client'),true,'other org-admin grant still valid in DEV20');
 assert.equal((await result(()=>readScope(e.binding,selected,'clients',now))).ok,false,'selected disabled grant does not fall through');
});
test('disabled scope invalidation remains fail closed for mapped reads and writes',async t=>{
 const e=setup(t),store=createStore(e.binding);const h=e.all("SELECT * FROM host WHERE brand='a' AND org='o'")[0],g=e.all("SELECT * FROM grant_record WHERE id='ba'")[0],p=e.principal(g,h);
 e.db.exec("UPDATE brand SET enabled=0,epoch=2 WHERE org='o' AND id='a'");
 assert.equal(e.oracle(e.snapshot(),p,h,'a','c','invite_customer'),false);
 assert.equal((await result(()=>readScope(e.binding,p,'clients',now))).ok,false);
 assert.equal((await result(()=>store.issue(p,{brand:'a',client:'c',recipient:'cust',digest:'b'.repeat(64),management_id:'b'.repeat(32),now,ttl:90}))).ok,false);
});

test('DEV36 duplicate host audience rejected across organizations including disabled hosts and REPLACE',t=>{
 const e=setup(t),before=JSON.stringify(e.all('SELECT * FROM host ORDER BY origin'));
 for(const verb of ['INSERT','INSERT OR REPLACE','INSERT OR IGNORE']){
  assert.throws(()=>e.db.exec(verb+" INTO host VALUES('https://collision.example.test','https://identity.example.test','a','x','a',1,1)"));
 }
 assert.equal(JSON.stringify(e.all('SELECT * FROM host ORDER BY origin')),before);
 e.db.exec("UPDATE host SET enabled=0,epoch=2 WHERE origin='https://a.example.test'");
 assert.throws(()=>e.db.exec("INSERT INTO host VALUES('https://collision.example.test','https://identity.example.test','a','x','a',1,1)"));
 e.db.exec("INSERT INTO host VALUES('https://different.example.test','https://different.example.test','a','x','a',1,1)");
 assert.equal(e.all("SELECT count(*) n FROM host WHERE audience='a'")[0].n,2);
});
test('DEV36 local redundant parent guards deny orphan inserts without relying on foreign_keys',t=>{
 const e=setup(t);e.db.exec('PRAGMA foreign_keys=OFF');
 assert.equal(e.all('PRAGMA foreign_keys')[0].foreign_keys,0);
 for(const sql of [
  "INSERT INTO brand VALUES('missing','a',1,1)",
  "INSERT INTO client VALUES('o','missing','c',1,1)",
  "INSERT INTO host VALUES('https://orphan.example.test','https://identity.example.test','orphan','missing','',1,1)",
  "INSERT INTO grant_record VALUES('orphan','https://identity.example.test','orphan','org_admin','missing','','',1,1)",
  "INSERT INTO grant_record VALUES('orphan','https://identity.example.test','orphan','customer','o','a','missing',1,1)"
 ])assert.throws(()=>e.db.exec(sql),/orphan/);
 e.db.exec('PRAGMA foreign_keys=ON');
 assert.equal(e.all('PRAGMA foreign_key_check').length,0);
});
test('DEV36 isolated legacy-corruption fixture denies orphan principal without global outage',async t=>{
 const e=setup(t),store=createStore(e.binding);
 const h=e.all("SELECT * FROM host WHERE origin='https://admin.example.test'")[0];
 const g=e.all("SELECT * FROM grant_record WHERE id='p'")[0],p=e.principal(g,h);
 const before=await readScope(e.binding,p,'clients',now);
 // Deliberately remove one validation trigger ONLY in disposable test DB to model preexisting bad data.
 e.db.exec("DROP TRIGGER grant_scope; INSERT INTO grant_record VALUES('legacy-orphan','https://identity.example.test','legacy','customer','x','missing','missing',1,1)");
 const xh=e.all("SELECT * FROM host WHERE org='x'")[0],xg=e.all("SELECT * FROM grant_record WHERE id='legacy-orphan'")[0];
 const xp=e.principal(xg,xh);
 assert.equal(e.oracle(e.snapshot(),p,h,'a','c','view_client'),false,'global pure oracle deliberately fails on corrupt global snapshot');
 assert.deepEqual(await readScope(e.binding,p,'clients',now),before,'unrelated healthy tenant remains available');
 assert.equal((await result(()=>readScope(e.binding,xp,'customerContext',now))).ok,false);
 assert.equal((await result(()=>store.issue(p,{brand:'a',client:'c',recipient:'legacy-orphan',digest:'d'.repeat(64),management_id:'d'.repeat(32),now,ttl:90}))).ok,false);
 assert.equal((await result(()=>store.issue(p,{brand:'a',client:'c',recipient:'cust',digest:'e'.repeat(64),management_id:'e'.repeat(32),now,ttl:90}))).ok,true);
});
