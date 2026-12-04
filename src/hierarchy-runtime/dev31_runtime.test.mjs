import {test} from 'node:test';import assert from 'node:assert/strict';import {DatabaseSync} from 'node:sqlite';import {readFileSync} from 'node:fs';import {createIdentity,createIntegratedHandler} from './dev30_identity.mjs';import {createProtectedRuntime} from './dev31_worker.mjs';import {createKeySource} from './dev31_keys.mjs';import assets from './dev31_assets.mjs';
const I='https://fixture.cloudflareaccess.com',A='https://admin.example.test',B='https://a.example.test',NOW=1000000;const pair=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);const jwk={...await crypto.subtle.exportKey('jwk',pair.publicKey),kid:'fixture-key',alg:'RS256',use:'sig'};
const hosts=[{origin:A,issuer:I,audience:'parent',subjects:[{subject:'parent',grant:'p',enabled:true}]},{origin:B,issuer:I,audience:'a',subjects:[{subject:'customer',grant:'cust',enabled:true},{subject:'manager',grant:'ba',enabled:true},{subject:'disabled',grant:'disabled',enabled:false},{subject:'newcustomer',grant:'new',enabled:true}]}];const payload={iss:I,aud:['parent'],sub:'parent',email:'synthetic@example.test',type:'app',iat:990,exp:1100,nbf:990};const header={alg:'RS256',typ:'JWT',kid:'fixture-key'};const enc=s=>Buffer.from(s).toString('base64url');async function token(p=payload,h=header){const text=enc(typeof h==='string'?h:JSON.stringify(h))+'.'+enc(typeof p==='string'?p:JSON.stringify(p));return text+'.'+Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',pair.privateKey,new TextEncoder().encode(text))).toString('base64url')}
const req=(o,j,path='/api/admin/audit',body={after:0,limit:10})=>new Request(o+path,{method:'POST',headers:{'cf-access-jwt-assertion':j,'origin':o,'sec-fetch-site':'same-origin','content-type':'application/json'},body:JSON.stringify(body)});const identity=(opts={})=>createIdentity({hosts,getKeys:async issuer=>{assert.equal(issuer,I);return [jwk]},clock:()=>NOW,...opts});
function env(t,opts={}){const db=new DatabaseSync(':memory:',{enableForeignKeyConstraints:true});t.after(()=>db.close());for(const f of ['dev26_schema.sql','dev26_fixture.sql','dev27_admin_schema.sql'])db.exec(readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('https://identity.example.test',I));db.prepare('INSERT INTO directory_identity VALUES(?,?,1)').run(I,'newcustomer');const binding={prepare(sql){return {bind(...values){return {sql,values}}}},async batch(stmts){if(opts.beforeBatch)opts.beforeBatch(db,stmts);db.exec('BEGIN IMMEDIATE');try{const r=stmts.map(({sql,values})=>({success:true,results:db.prepare(sql).all(...values)}));db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}}};const handler=createIntegratedHandler({db:binding,hosts,getKeys:async()=>[jwk],resolveTarget:async(_p,h)=>h==='new'?{id:'new',issuer:I,subject:'newcustomer',role:'customer',org:'o',brand:'a',client:'c'}:null,rateLimiter:{limit:async()=>({success:true})},clock:()=>NOW,...opts.handler});const call=async(o,j,path,b)=>{const r=await handler(req(o,j,path,b));return {status:r.status,body:await r.json()}};return{db,call,binding}}
const ip='/api/admin/invitations/issue',rp='/api/customer/redeem',sp='/api/customer/status',ap='/api/admin/audit',cp='/api/admin/grants/change';const issue={brand:'a',client:'c',recipient:'cust',ttl:90};const cust=()=>token({...payload,sub:'customer',aud:['a']});

const reply=(keys=[jwk])=>new Response(JSON.stringify({keys}),{headers:{'content-type':'application/json'}});
function runtime(t,opts={}){const {db,binding}=env(t);let count=0;const fetcher=opts.fetcher??(async(url,o)=>{assert.equal(url,I+'/cdn-cgi/access/certs');assert.equal(o.redirect,'error');count++;return reply()});const rt=createProtectedRuntime({hosts,assets,resolveTarget:async()=>null,clock:()=>NOW,fetcher});const bindings={SOCIAL_STAGING_MODE:'synthetic-only',SOCIAL_DB:binding,SOCIAL_RATE_LIMITER:{limit:async()=>({success:true})},...opts.bindings};return {db,call:r=>rt.fetch(r,bindings),count:()=>count};}
const get=(o,path,j,method='GET')=>new Request(o+path,{method,headers:j?{'cf-access-jwt-assertion':j}:{}});
for(const [path,o,who] of [['/dashboard.html',A,token],['/dashboard.css',A,token],['/dev30_dashboard.js',A,token],['/customer.html',B,cust],['/customer.css',B,cust],['/dev30_customer.js',B,cust]])test('protected asset '+path,async t=>{const e=runtime(t);assert.equal((await e.call(get(o,path))).status,403);const r=await e.call(get(o,path,await who()));assert.equal(r.status,200);assert.equal(await r.text(),assets[path]);assert.match(r.headers.get('cache-control'),/no-store/);assert.match(r.headers.get('content-security-policy'),/frame-ancestors 'none'/);assert.equal(r.headers.get('x-robots-tag'),'noindex, nofollow');});
test('wrong roles denied assets',async t=>{const e=runtime(t);assert.equal((await e.call(get(B,'/dashboard.html',await cust()))).status,403);assert.equal((await e.call(get(A,'/customer.html',await token()))).status,403)});
test('unknown paths, methods, queries, origins denied',async t=>{const e=runtime(t),j=await token();for(const p of ['/','/dev31_worker.mjs','/dev26_schema.sql','/dashboard.html?x=1','/dashboard.html/','/constructor'])assert.equal((await e.call(get(A,p,j))).status,403);assert.equal((await e.call(get(A,'/dashboard.html',j,'HEAD'))).status,403);assert.equal((await e.call(get('https://other.example.test','/dashboard.html',j))).status,403)});
test('revocation blocks assets despite valid JWT',async t=>{const e=runtime(t),j=await token();assert.equal((await e.call(get(A,'/dashboard.html',j))).status,200);e.db.exec("UPDATE grant_record SET enabled=0,epoch=2 WHERE id='p'");assert.equal((await e.call(get(A,'/dashboard.html',j))).status,403)});
test('missing staging mode and limiter deny',async t=>{for(const b of [{SOCIAL_STAGING_MODE:'production'},{SOCIAL_RATE_LIMITER:null},{SOCIAL_DB:null}])assert.equal((await runtime(t,{bindings:b}).call(get(A,'/dashboard.html',await token()))).status,403)});
test('limiter denied static asset',async t=>{assert.equal((await runtime(t,{bindings:{SOCIAL_RATE_LIMITER:{limit:async()=>({success:false})}}}).call(get(A,'/dashboard.html',await token()))).status,403)});
test('signed full invitation flow through worker',async t=>{const e=runtime(t),a=await token(),c=await cust();const i=await e.call(req(A,a,ip,issue));assert.equal(i.status,201);const {invitation}=await i.json();const red=await e.call(req(B,c,rp,{invitation}));assert.equal(red.status,200);const {attempt}=await red.json();const s=await e.call(req(B,c,sp,{attempt}));assert.equal(s.status,200);assert.equal((await s.json()).canIntegrate,false);assert.equal(e.count(),1)});
test('bounded cache rotation, issuer isolation and no mutable shared keys',async()=>{let now=1000000,n=0;const k2={...jwk,kid:'rotated'};const get=createKeySource({issuers:[I,'https://other.cloudflareaccess.com'],clock:()=>now,fetcher:async()=>reply([++n===1?jwk:k2])});const old=await get(I);old[0].kid='tampered';assert.equal((await get(I))[0].kid,jwk.kid);assert.equal(n,1);await assert.rejects(()=>get('https://evil.test'));assert.equal(n,1);assert.equal((await get('https://other.cloudflareaccess.com'))[0].kid,'rotated');now+=60000;assert.equal((await get(I))[0].kid,'rotated');assert.equal(n,3)});
test('expired keys never reused after failure, cooldown works',async()=>{let now=1000000,n=0;const get=createKeySource({issuers:[I],clock:()=>now,fetcher:async()=>++n===1?reply():new Response('bad',{status:503})});await get(I);now+=60000;await assert.rejects(()=>get(I));await assert.rejects(()=>get(I));assert.equal(n,2);now+=5000;await assert.rejects(()=>get(I));assert.equal(n,3)});
for(const [label,fetcher] of [['duplicate kid',async()=>reply([jwk,jwk])],['invalid key',async()=>reply([{...jwk,n:'AQ'}])],['wrong media',async()=>new Response('{}')],['oversize',async()=>new Response('x'.repeat(33000),{headers:{'content-type':'application/json'}})],['redirect',async()=>Response.redirect('https://other.test')],['non-RSA',async()=>reply([{...jwk,kty:'EC'}])]])test('key retrieval rejects '+label,async()=>{await assert.rejects(()=>createKeySource({issuers:[I],fetcher,clock:()=>NOW})(I))});
test('clock rollback clears cache and fails closed',async()=>{let now=NOW;const get=createKeySource({issuers:[I],fetcher:async()=>reply(),clock:()=>now});await get(I);now--;await assert.rejects(()=>get(I))});
test('cold concurrent request held instead of cross-request promise reuse',async()=>{let release;const get=createKeySource({issuers:[I],clock:()=>NOW,fetcher:()=>new Promise(r=>{release=r})});const p=get(I);await assert.rejects(()=>get(I));release(reply());assert.equal((await p)[0].kid,jwk.kid)});
test('abort timeout denies',async()=>{const get=createKeySource({issuers:[I],timeout:100,fetcher:async(_u,o)=>new Promise((_,reject)=>o.signal.addEventListener('abort',()=>reject(Error('abort'))))});await assert.rejects(()=>get(I))});
import {createEntry} from './dev31_entry.mjs';
test('entry config and actual signed grant change',async t=>{const {binding}=env(t);const entry=createEntry({clock:()=>NOW,fetcher:async()=>reply()});const cfg={hosts,targets:[{id:'new',issuer:I,subject:'newcustomer',role:'customer',org:'o',brand:'a',client:'c'}]};const en={SOCIAL_STAGING_MODE:'synthetic-only',SOCIAL_DB:binding,SOCIAL_RATE_LIMITER:{limit:async()=>({success:true})},SOCIAL_STAGING_CONFIG:JSON.stringify(cfg)};const j=await token();assert.equal((await entry.fetch(get(A,'/dashboard.html',j),en)).status,200);assert.equal((await entry.fetch(req(A,j,cp,{target:'new',event:'assign',expected:0}),en)).status,200);assert.equal((await entry.fetch(get(A,'/dashboard.html',j),{...en,SOCIAL_STAGING_CONFIG:'{}'})).status,403);assert.equal((await entry.fetch(get(A,'/dashboard.html',j),en)).status,200)});
test('entry rejects duplicate directory handles and unknown config fields',async t=>{const {binding}=env(t);const entry=createEntry({clock:()=>NOW,fetcher:async()=>reply()});const target={id:'new',issuer:I,subject:'newcustomer',role:'customer',org:'o',brand:'a',client:'c'};const en={SOCIAL_STAGING_MODE:'synthetic-only',SOCIAL_DB:binding,SOCIAL_RATE_LIMITER:{limit:async()=>({success:true})}};for(const cfg of [{hosts,targets:[target,target]},{hosts,targets:[],provider:'live'},{hosts:[{...hosts[0],extra:true}],targets:[]}])assert.equal((await entry.fetch(get(A,'/dashboard.html',await token()),{...en,SOCIAL_STAGING_CONFIG:JSON.stringify(cfg)})).status,403)});

test('entry rejects duplicate decoded config members at root and nested scopes',async t=>{
 const {binding}=env(t),entry=createEntry({clock:()=>NOW,fetcher:async()=>reply()}),j=await token();
 const en={SOCIAL_STAGING_MODE:'synthetic-only',SOCIAL_DB:binding,SOCIAL_RATE_LIMITER:{limit:async()=>({success:true})}};
 const good=JSON.stringify({hosts,targets:[]});
 for(const raw of [
  good.replace('"targets":[]','"targets":[null],"targets":[]'),
  good.replace('"targets":[]','"tar\\u0067ets":[null],"targets":[]'),
  good.replace('"audience":"parent"','"audience":"wrong","audience":"parent"'),
  good.replace('"enabled":true','"enabled":false,"enabled":true')
 ]){assert.notEqual(raw,good);assert.equal((await entry.fetch(get(A,'/dashboard.html',j),{...en,SOCIAL_STAGING_CONFIG:raw})).status,403)}
 assert.equal((await entry.fetch(get(A,'/dashboard.html',j),{...en,SOCIAL_STAGING_CONFIG:good})).status,200);
});
test('key source rejects duplicate decoded JWKS members without caching keys',async()=>{
 const good=JSON.stringify({keys:[jwk]});
 for(const raw of [
  good.replace('"keys":','"keys":[],"keys":'),
  good.replace('"keys":','"k\\u0065ys":[],"keys":'),
  good.replace('"kid":"fixture-key"','"kid":"other","kid":"fixture-key"'),
  good.replace('"kty":"RSA"','"kty":"EC","kty":"RSA"')
 ]){assert.notEqual(raw,good);let n=0;const get=createKeySource({issuers:[I],clock:()=>NOW,fetcher:async()=>{n++;return new Response(raw,{headers:{'content-type':'application/json'}})}});await assert.rejects(()=>get(I));await assert.rejects(()=>get(I));assert.equal(n,1)}
});

test('deployable entry rejects noncanonical, IP and port-bearing host configs without affecting valid DNS hosts',async t=>{
 const {binding}=env(t),entry=createEntry({clock:()=>NOW,fetcher:async()=>reply()}),j=await token();
 const en={SOCIAL_STAGING_MODE:'synthetic-only',SOCIAL_DB:binding,SOCIAL_RATE_LIMITER:{limit:async()=>({success:true})}};
 const good={hosts,targets:[]};assert.equal((await entry.fetch(get(A,'/dashboard.html',j),{...en,SOCIAL_STAGING_CONFIG:JSON.stringify(good)})).status,200);
 for(const origin of ['https://127.0.0.1','https://127.0.0.1:8443','https://localhost','https://a.example.test:443','https://a.example.test:8443','https://A.example.test','https://a.example.test.','https://a.example.test/path','https://[::1]']){
  const cfg={hosts:[hosts[0],{...hosts[1],origin}],targets:[]};
  assert.equal((await entry.fetch(get(A,'/dashboard.html',j),{...en,SOCIAL_STAGING_CONFIG:JSON.stringify(cfg)})).status,403,origin);
 }
 assert.equal((await entry.fetch(get(A,'/dashboard.html',j),{...en,SOCIAL_STAGING_CONFIG:JSON.stringify(good)})).status,200);
});

test('DEV34 rejects duplicate issuer/audience on distinct origins before any key retrieval',async t=>{
 const duplicate=[hosts[0],{...hosts[1],audience:hosts[0].audience}];
 assert.throws(()=>identity({hosts:duplicate}),/Invalid identity configuration/);
 const {binding}=env(t);let calls=0;
 const entry=createEntry({clock:()=>NOW,fetcher:async()=>{calls++;return reply()}});
 const en={SOCIAL_STAGING_MODE:'synthetic-only',SOCIAL_DB:binding,SOCIAL_RATE_LIMITER:{limit:async()=>({success:true})},SOCIAL_STAGING_CONFIG:JSON.stringify({hosts:duplicate,targets:[]})};
 assert.equal((await entry.fetch(get(A,'/dashboard.html',await token()),en)).status,403);
 assert.equal(calls,0);
});
test('DEV34 signed multi-app, repeated or wrong audience tokens fail closed; single audience remains accepted',async()=>{
 const auth=identity();
 for(const aud of [['parent','a'],['parent','parent'],['a'],[], 'parent']){
  const j=await token({...payload,aud});
  assert.equal(await auth(get(A,'/dashboard.html',j),A),null);
 }
 assert.equal((await auth(get(A,'/dashboard.html',await token()),A)).verified,true);
});
test('DEV34 equal audience labels on different trusted issuers are not conflated',()=>{
 const other={...hosts[1],issuer:'https://other.cloudflareaccess.com',audience:hosts[0].audience};
 assert.doesNotThrow(()=>identity({hosts:[hosts[0],other]}));
});

test('DEV35 trusted subject hold invalidates every grant across orgs and hosts; unrelated subjects and issuers survive',async t=>{
 const e=runtime(t),a=await token(),c=await cust();
 e.db.prepare("INSERT INTO grant_record VALUES('cross',?,?, 'customer','x','a','c',1,1)").run(I,'parent');
 e.db.prepare("INSERT INTO grant_record VALUES('otherissuer',?,?, 'customer','o','a','c',1,1)").run('https://other.cloudflareaccess.com','parent');
 assert.equal((await e.call(get(A,'/dashboard.html',a))).status,200);
 const i=await e.call(req(A,a,ip,issue));assert.equal(i.status,201);const {invitation}=await i.json();
 e.db.prepare('INSERT INTO subject_hold VALUES(?,?)').run(I,'parent');
 const held=e.db.prepare('SELECT id,enabled,epoch FROM grant_record WHERE issuer=? AND subject=? ORDER BY id').all(I,'parent');
 assert.deepEqual(held.map(x=>[x.id,x.enabled,x.epoch]),[['alt',0,2],['cross',0,2],['p',0,2]]);
 assert.equal(e.db.prepare("SELECT enabled FROM grant_record WHERE id='otherissuer'").get().enabled,1);
 assert.equal(e.db.prepare("SELECT enabled FROM grant_record WHERE id='cust'").get().enabled,1);
 assert.equal((await e.call(get(A,'/dashboard.html',a))).status,403);
 assert.equal((await e.call(req(B,c,rp,{invitation}))).status,403);
 assert.equal((await e.call(get(B,'/customer.html',c))).status,200);
 assert.equal(e.db.prepare("SELECT count(*) n FROM audit WHERE kind='grant_record' AND object_id IN ('alt','cross','p')").get().n,3);
});
test('DEV35 hold is immutable, blocks direct new active grants and reactivation, including preassignment holds',t=>{
 const {db}=env(t);const hold=db.prepare('INSERT INTO subject_hold VALUES(?,?)');hold.run(I,'customer');hold.run(I,'newcustomer');
 assert.throws(()=>db.prepare('INSERT OR REPLACE INTO subject_hold VALUES(?,?)').run(I,'customer'));
 assert.throws(()=>db.prepare('DELETE FROM subject_hold WHERE issuer=? AND subject=?').run(I,'customer'));
 assert.throws(()=>db.prepare('UPDATE subject_hold SET subject=? WHERE issuer=? AND subject=?').run('changed',I,'customer'));
 assert.throws(()=>db.exec("UPDATE grant_record SET enabled=1,epoch=3 WHERE id='cust'"));
 assert.throws(()=>db.prepare("INSERT INTO grant_record VALUES('fresh',?,?, 'customer','o','a','c',1,1)").run(I,'newcustomer'));
 assert.equal(db.prepare("SELECT enabled FROM grant_record WHERE id='cust'").get().enabled,0);
});
test('DEV35 admin cannot assign held subject despite directory eligibility; no orphan event',async t=>{
 const e=env(t);e.db.prepare('INSERT INTO subject_hold VALUES(?,?)').run(I,'newcustomer');
 const a=await token(),r=await e.call(A,a,cp,{target:'new',event:'assign',expected:0});
 assert.equal(r.status,403);assert.equal(e.db.prepare("SELECT count(*) n FROM admin_event WHERE target_grant='new'").get().n,0);
 assert.equal(e.db.prepare("SELECT count(*) n FROM grant_record WHERE id='new'").get().n,0);
});
test('DEV35 customer hold invalidates redeemed attempt and protects all read routes',async t=>{
 const e=runtime(t),a=await token(),c=await cust();
 const i=await e.call(req(A,a,ip,issue));assert.equal(i.status,201);const {invitation}=await i.json();
 const red=await e.call(req(B,c,rp,{invitation}));assert.equal(red.status,200);const {attempt}=await red.json();
 e.db.prepare('INSERT INTO subject_hold VALUES(?,?)').run(I,'customer');
 assert.equal((await e.call(req(B,c,sp,{attempt}))).status,403);
 assert.equal((await e.call(req(B,c,'/api/customer/context',{}))).status,403);
 assert.equal((await e.call(get(B,'/customer.html',c))).status,403);
 assert.equal((await e.call(req(A,a,ip,issue))).status,403);
});
test('DEV35 subject hold transaction rolls back if grant transition cannot complete',t=>{
 const {db}=env(t);
 db.exec("CREATE TRIGGER test_deny BEFORE UPDATE ON grant_record WHEN OLD.id='p' BEGIN SELECT RAISE(ABORT,'test failure'); END");
 assert.throws(()=>db.prepare('INSERT INTO subject_hold VALUES(?,?)').run(I,'parent'));
 assert.equal(db.prepare('SELECT count(*) n FROM subject_hold').get().n,0);
 assert.deepEqual(db.prepare("SELECT enabled,epoch FROM grant_record WHERE id IN ('p','alt') ORDER BY id").all().map(x=>[x.enabled,x.epoch]),[[1,1],[1,1]]);
});

test('DEV35 subject hold between HTTP precheck and invitation write denies the mutation',async t=>{
 let armed=false;
 const e=env(t,{beforeBatch(db,stmts){
  if(armed&&stmts.some(s=>s.sql.includes('INSERT INTO invite('))){
   armed=false;db.prepare('INSERT INTO subject_hold VALUES(?,?)').run(I,'parent');
  }
 }});
 const a=await token();
 armed=true;
 const r=await e.call(A,a,ip,issue);
 assert.equal(armed,false);
 assert.equal(r.status,403);
 assert.equal(e.db.prepare('SELECT count(*) n FROM invite').get().n,0);
});
