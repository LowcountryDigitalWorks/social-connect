import {test} from 'node:test';
import assert from 'node:assert/strict';
import {authorizeHierarchy as auth} from '../hierarchy-auth.mjs';
const I='https://identity.example.test', A='https://admin.example.test', B='https://brand.example.test', X='https://other.example.test';
const roles=['org_admin','brand_admin','operator','customer'];
const actions=['list_brands','list_clients','view_client','invite_customer','revoke_invitation','connect_start','approve_content','unknown'];
const fixture=()=>({
 organizations:[{org:'o',enabled:true},{org:'x',enabled:true}],
 brands:[{org:'o',brand:'b',enabled:true},{org:'x',brand:'b',enabled:true}],
 clients:[{org:'o',brand:'b',client:'c',enabled:true},{org:'o',brand:'b',client:'d',enabled:true},{org:'x',brand:'b',client:'c',enabled:true}],
 hosts:[{origin:A,issuer:I,audience:'parent',org:'o',brand:null,enabled:true},{origin:B,issuer:I,audience:'brand',org:'o',brand:'b',enabled:true},{origin:X,issuer:I,audience:'other',org:'x',brand:'b',enabled:true}],
 grants:roles.map(role=>({issuer:I,subject:role,role,org:'o',brand:role==='org_admin'?null:'b',client:role==='org_admin'||role==='brand_admin'?null:'c',enabled:true}))
});
const principal=(role,host=B)=>({issuer:I,subject:role,audience:host===A?'parent':host===B?'brand':'other',kind:'human',verified:true});
const request=(action='view_client',host=B)=>({origin:host,org:host===X?'x':'o',brand:action==='list_brands'?null:'b',client:['list_brands','list_clients'].includes(action)?null:'c',action});
// Frozen oracle expectations independently enumerated, not generated from implementation.
const allowed={org_admin:{[A]:actions.slice(0,5),[B]:actions.slice(1,5)},brand_admin:{[A]:[],[B]:actions.slice(1,5)},operator:{[A]:[],[B]:['view_client','invite_customer','revoke_invitation']},customer:{[A]:[],[B]:['view_client','connect_start','approve_content']}};
for(const role of roles)for(const host of [A,B,X])for(const action of actions)
 test('DEV37 matrix '+role+' '+host+' '+action,()=>assert.equal(auth(fixture(),principal(role,host),request(action,host)),(allowed[role][host]??[]).includes(action)));
const malformed=[
 ['null snapshot',()=>null],['array snapshot',()=>[]],['primitive snapshot',()=>42],
 ['extra snapshot field',s=>({...s,extra:true})],['missing snapshot field',s=>{delete s.hosts;return s}],
 ['nonarray grants',s=>({...s,grants:{}})],['null grant',s=>{s.grants.push(null);return s}],
 ['extra grant field',s=>{s.grants[0].email='synthetic';return s}],['missing grant field',s=>{delete s.grants[0].subject;return s}],
 ['nonboolean enabled',s=>{s.organizations[0].enabled=1;return s}],['invalid role',s=>{s.grants[0].role='owner';return s}],
 ['org_admin brand',s=>{s.grants[0].brand='b';return s}],['org_admin client',s=>{s.grants[0].client='c';return s}],
 ['brand_admin client',s=>{s.grants[1].client='c';return s}],['customer missing client',s=>{s.grants[3].client=null;return s}],
 ['duplicate org',s=>{s.organizations.push({...s.organizations[0]});return s}],['duplicate brand',s=>{s.brands.push({...s.brands[0]});return s}],
 ['duplicate client',s=>{s.clients.push({...s.clients[0]});return s}],['duplicate host',s=>{s.hosts.push({...s.hosts[0]});return s}],
 ['duplicate grant differing enabled',s=>{s.grants.push({...s.grants[0],enabled:false});return s}],
 ['orphan brand',s=>{s.brands.push({org:'missing',brand:'b',enabled:true});return s}],
 ['orphan client',s=>{s.clients.push({org:'o',brand:'missing',client:'c',enabled:true});return s}],
 ['orphan host',s=>{s.hosts.push({...s.hosts[1],origin:'https://orphan.example.test',brand:'missing'});return s}],
 ['orphan grant',s=>{s.grants.push({...s.grants[3],subject:'orphan',client:'missing'});return s}],
 ['malformed id',s=>{s.grants[0].subject='invalid.id';return s}],
 ['http origin',s=>{s.hosts[0].origin='http://admin.example.test';return s}],
 ['wildcard origin',s=>{s.hosts[0].origin='https://*.example.test';return s}],
 ['uppercase origin',s=>{s.hosts[0].origin='https://Admin.example.test';return s}]
];
for(const [label,mutate] of malformed)test('DEV37 malformed '+label,()=>assert.equal(auth(mutate(fixture()),principal('org_admin'),request()),false));
for(const [label,change] of [['wrong host org',{org:'x'}],['unknown action',{action:'unknown'}],['missing brand',{brand:null}],['unknown client',{client:'missing'}],['extra request key',{extra:true}],['list_brands nonnull scope',{action:'list_brands'}]])
 test('DEV37 request '+label,()=>assert.equal(auth(fixture(),principal('org_admin'),{...request(),...change}),false));
for(const [label,change] of [['unverified',{verified:false}],['service',{kind:'service'}],['wrong issuer',{issuer:'https://other.example.test'}],['wrong audience',{audience:'wrong'}],['unknown subject',{subject:'unknown'}],['extra principal key',{email:'synthetic'}]])
 test('DEV37 principal '+label,()=>assert.equal(auth(fixture(),{...principal('org_admin'),...change},request()),false));
test('DEV37 additive grant: disabled parent plus valid brand grant permits scoped action only',()=>{
 const s=fixture();s.grants[0].enabled=false;s.grants.push({...s.grants[1],subject:'org_admin'});
 assert.equal(auth(s,principal('org_admin'),request()),true);
 assert.equal(auth(s,principal('org_admin',A),request('list_brands',A)),false);
});
test('DEV37 additive customer plus admin is accepted by frozen contract, not a pilot SoD approval',()=>{
 const s=fixture();s.grants.push({...s.grants[3],subject:'org_admin'});
 assert.equal(auth(s,principal('org_admin'),request('approve_content')),true);
});
test('DEV37 throwing getter fails closed',()=>{
 const s=fixture();Object.defineProperty(s.grants[0],'role',{enumerable:true,get(){throw Error('fixture')}});
 assert.equal(auth(s,principal('org_admin'),request()),false);
});
