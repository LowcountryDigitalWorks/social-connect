// Source-only authorization contract; intentionally not imported by the staging Worker.
export function authorizeHierarchy(snapshot, principal, request) {
  // All three inputs are server-derived. principal is the result of an upstream
  // signature/expiry verifier, never a decoded token or a browser-supplied object.
  try {
    const id = x => typeof x === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(x);
    const origin = x => typeof x === 'string' && x.length <= 253 &&
      /^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(x);
    const exact = (x, keys) => x !== null && typeof x === 'object' && !Array.isArray(x) &&
      Object.keys(x).length === keys.length && keys.every(k => Object.hasOwn(x,k));
    const uniq = (items, key) => new Set(items.map(key)).size === items.length;
    const tuple = (...v) => JSON.stringify(v);
    const same = (a,b) => a.org === b.org && a.brand === b.brand;
    const org = x => exact(x,['org','enabled']) && id(x.org) && typeof x.enabled === 'boolean';
    const brand = x => exact(x,['org','brand','enabled']) && id(x.org) && id(x.brand) && typeof x.enabled === 'boolean';
    const client = x => exact(x,['org','brand','client','enabled']) && id(x.org) && id(x.brand) && id(x.client) && typeof x.enabled === 'boolean';
    if (!exact(snapshot,['organizations','brands','clients','hosts','grants']) ||
        !Object.values(snapshot).every(Array.isArray)) return false;
    const {organizations,brands,clients,hosts,grants}=snapshot;
    if (!organizations.every(org) || !uniq(organizations,x=>x.org) ||
        !brands.every(brand) || !uniq(brands,x=>tuple(x.org,x.brand)) ||
        !clients.every(client) || !uniq(clients,x=>tuple(x.org,x.brand,x.client))) return false;
    const hasOrg = (o,active=false) => organizations.some(x=>x.org===o&&(!active||x.enabled));
    const hasBrand = (o,b,active=false) => brands.some(x=>x.org===o&&x.brand===b&&(!active||x.enabled));
    const hasClient = (o,b,c,active=false) => clients.some(x=>x.org===o&&x.brand===b&&x.client===c&&(!active||x.enabled));
    if (!brands.every(x=>hasOrg(x.org)) || !clients.every(x=>hasBrand(x.org,x.brand))) return false;
    if (!hosts.every(x=>exact(x,['origin','issuer','audience','org','brand','enabled'])&&
        origin(x.origin)&&origin(x.issuer)&&id(x.audience)&&id(x.org)&&hasOrg(x.org)&&
        (x.brand===null||(id(x.brand)&&hasBrand(x.org,x.brand)))&&typeof x.enabled==='boolean') ||
        !uniq(hosts,x=>x.origin)) return false;
    const roles=['org_admin','brand_admin','operator','customer'];
    if (!grants.every(g=>exact(g,['issuer','subject','role','org','brand','client','enabled'])&&
        origin(g.issuer)&&id(g.subject)&&roles.includes(g.role)&&id(g.org)&&hasOrg(g.org)&&
        typeof g.enabled==='boolean'&&
        (g.role==='org_admin' ? g.brand===null&&g.client===null :
         id(g.brand)&&hasBrand(g.org,g.brand)&&(g.role==='brand_admin' ? g.client===null :
         id(g.client)&&hasClient(g.org,g.brand,g.client)))) ||
        !uniq(grants,g=>tuple(g.issuer,g.subject,g.role,g.org,g.brand,g.client))) return false;
    if (!exact(principal,['issuer','subject','audience','kind','verified'])||
        principal.verified!==true||principal.kind!=='human'||!origin(principal.issuer)||
        !id(principal.subject)||!id(principal.audience)) return false;
    if (!exact(request,['origin','org','brand','client','action'])||!origin(request.origin)||!id(request.org)||
        !hasOrg(request.org,true)) return false;
    const host=hosts.find(h=>h.origin===request.origin);
    if (!host?.enabled||host.org!==request.org||host.issuer!==principal.issuer||
        host.audience!==principal.audience) return false;
    const {org:o,brand:b,client:c,action:a}=request;
    const listOrg=a==='list_brands', listBrand=a==='list_clients';
    if (listOrg ? b!==null||c!==null||host.brand!==null :
        !id(b)||!hasBrand(o,b,true)||(host.brand!==null&&host.brand!==b)||
        (listBrand ? c!==null : !id(c)||!hasClient(o,b,c,true))) return false;
    return grants.some(g=>{
      if (!g.enabled||g.issuer!==principal.issuer||g.subject!==principal.subject||g.org!==o) return false;
      // Parent administrators manage only platform records, not provider consent or customer approvals.
      if (g.role==='org_admin') return ['list_brands','list_clients','view_client','invite_customer','revoke_invitation'].includes(a);
      if (host.brand===null||!same(g,request)) return false;
      if (g.role==='brand_admin') return ['list_clients','view_client','invite_customer','revoke_invitation'].includes(a);
      if (g.client!==c) return false;
      if (g.role==='operator') return ['view_client','invite_customer','revoke_invitation'].includes(a);
      if (g.role==='customer') return ['view_client','connect_start','approve_content'].includes(a);
      return false;
    });
  } catch { return false; }
}
