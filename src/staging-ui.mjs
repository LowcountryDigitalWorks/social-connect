import {createStagingClient,platforms} from './staging-client.mjs';
const api=createStagingClient(),$=id=>document.getElementById(id);
const label={FACEBOOK:'Facebook',INSTAGRAM:'Instagram',LINKEDIN:'LinkedIn',YOUTUBE:'YouTube',GOOGLEMYBUSINESS:'Google Business Profile'};
const say=(s,kind='')=>{const e=$('message');e.textContent=s;e.dataset.kind=kind};
const busy=async(fn)=>{if(document.body.dataset.busy==='true')return;document.body.dataset.busy='true';const controls=[...document.querySelectorAll('button,select,input')];const old=controls.map(c=>c.disabled);controls.forEach(c=>c.disabled=true);try{await fn()}catch{say('Request unavailable. Access may have expired or the invitation may be invalid. No success has been confirmed.','error')}finally{controls.forEach((c,i)=>c.disabled=old[i]);document.body.dataset.busy='false';sync()}};
let clients=[],attempt=null,scope=null,canRefresh=false,loaded=false,epoch=0;
const agency=document.body.dataset.page==='agency';
function sync(){if(document.body.dataset.busy==='true')return;if(agency){$('issue').disabled=!loaded||!clients.length||!$('client').value;$('cancel').disabled=$('issue').disabled;$('clear').disabled=$('issued').hidden}else{$('refresh').disabled=!canRefresh;$('reset').disabled=!attempt&&!$('code').value;$('redeem').disabled=!!attempt||!$('code').value}}
function option(v,t){const e=document.createElement('option');e.value=v;e.textContent=t;return e}
function clearIssued(){$('issued').hidden=true;$('issuedCode').value='';$('expiry').textContent='';sync()}
function renderStatus(r){const t={started:'Invitation redeemed. Social authorization has not started.',callback_seen:'Callback observed. Provider authorization has not been verified.',expired:'This staging attempt has expired.',cancelled:'This staging attempt has been cancelled.'};$('state').hidden=false;$('scope').textContent=label[r.platform]+' · Client '+r.client;$('stateText').textContent=t[r.status];$('stateBadge').textContent=r.status.replace('_',' ');canRefresh=['started','callback_seen'].includes(r.status);$('stateBadge').dataset.state=r.status;say('Status received from staging backend. No social account is connected.');sync()}
if(agency){
 for(const p of platforms)$('platform').append(option(p,label[p]));
 $('client').onchange=()=>{clearIssued();say('')};$('platform').onchange=()=>{clearIssued();say('')};
 $('load').onclick=()=>busy(async()=>{clearIssued();loaded=false;clients=[];$('client').replaceChildren();const r=await api.clients();clients=r.clients;loaded=!r.truncated;$('client').replaceChildren(...clients.map(x=>option(x.id,x.id)));if(r.truncated){$('client').replaceChildren();say('Client list is incomplete. Invitation actions are disabled.','error')}else say(clients.length?`${clients.length} authorized client assignment(s) loaded.`:'No authorized clients found.');});
 $('issue').onclick=()=>busy(async()=>{clearIssued();const generation=epoch;const r=await api.issue($('client').value,$('platform').value);if(generation!==epoch)return;$('issuedCode').value=r.invitation;$('expiry').textContent='Expires '+new Date(r.expires).toLocaleString();$('issued').hidden=false;say('Staging invitation issued. No email was sent. Share only with the intended synthetic test recipient.')});
 $('clear').onclick=clearIssued;
 $('cancel').onclick=()=>{if(!confirm('Cancel pending staging invitations and attempts for this client and platform? This does not revoke social-network access.'))return;busy(async()=>{clearIssued();await api.cancel($('client').value,$('platform').value);say('Cancellation processed. This is not confirmation of a revoked social-network connection.')})};
 $('load').click();
}else{
 $('code').oninput=sync;
 $('redeemForm').onsubmit=e=>{e.preventDefault();busy(async()=>{if(attempt)return;const input=$('code').value.trim();$('code').value='';const generation=epoch;const r=await api.redeem(input);if(generation!==epoch)return;attempt=r.attempt;scope={client:r.client,platform:r.platform};renderStatus(r)})};
 $('refresh').onclick=()=>busy(async()=>{if(!attempt)return;const generation=epoch;const r=await api.status(attempt);if(generation!==epoch)return;if(r.client!==scope.client||r.platform!==scope.platform)throw Error('scope');renderStatus(r)});
 $('reset').onclick=()=>{attempt=null;scope=null;canRefresh=false;$('code').value='';$('state').hidden=true;$('scope').textContent='';$('stateText').textContent='';$('stateBadge').textContent='';say('Local session cleared. This does not cancel an invitation or attempt on the server.');sync()};
}
// Never preserve invitation or attempt tokens across a page restore/navigation.
addEventListener('pagehide',()=>{epoch++;if(agency)clearIssued();else{attempt=null;scope=null;canRefresh=false;$('code').value='';$('state').hidden=true}});
addEventListener('pageshow',e=>{if(e.persisted){if(agency){loaded=false;clients=[];$('client').replaceChildren();clearIssued();$('load').click()}else{attempt=null;scope=null;canRefresh=false;$('code').value='';$('state').hidden=true;sync()}}});
sync();
