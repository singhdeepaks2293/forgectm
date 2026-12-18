//! Embedded GUI (no CDN). M1 screens only; M2-M5 nav shows honest
//! placeholders. GUI is only an API client — every action is /api/*.

pub const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ForgeCTM — Configuration Template Management (M1)</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,Arial,sans-serif;background:#f4f6f9;color:#16202e}
.app{display:flex;min-height:100vh}.side{width:232px;background:#101b2a;color:#dbe6f3;padding:16px 12px;flex:none}
.logo{font-size:21px;font-weight:800;color:#fff}.logo span{color:#ff7a1a}
.sub{font-size:11px;color:#8fa6bd;margin:2px 0 12px;line-height:1.5}
.grp{font-size:10px;text-transform:uppercase;letter-spacing:.08em;color:#7189a3;margin:13px 8px 4px}
.nav button{display:block;width:100%;text-align:left;background:none;border:0;color:#c7d6e6;padding:8px 10px;border-radius:8px;cursor:pointer;font-size:13.5px}
.nav button:hover{background:#1a2a3f}.nav button.on{background:#ff7a1a;color:#fff;font-weight:700}
.nav button .m{float:right;font-size:10px;opacity:.75}
.main{flex:1;padding:0 22px 30px;max-width:1220px;margin:0 auto;width:100%}
.strip{position:sticky;top:0;background:#101b2a;color:#dbe6f3;border-radius:0 0 12px 12px;padding:9px 14px;font-size:12.5px;display:flex;gap:16px;flex-wrap:wrap;z-index:5}
.strip b{color:#fff}.ok{color:#4ade80}.warn{color:#fbbf24}.unk{color:#cbd5e1}
h1{font-size:22px;margin:18px 0 4px}h2{font-size:16px;margin:0 0 10px}
.muted{color:#64748b;font-size:13px}.panel{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px;margin:13px 0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:11px;margin:14px 0}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:14px}.card .n{font-size:25px;font-weight:800}.card .l{font-size:12px;color:#64748b}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:#64748b;font-size:11px;text-transform:uppercase;padding:7px;border-bottom:1px solid #e2e8f0}
td{padding:8px 7px;border-bottom:1px solid #eef2f7;vertical-align:top}
.badge{display:inline-block;padding:2px 8px;border-radius:20px;font-size:11px;font-weight:700}
.b-ok{background:#dcfce7;color:#166534}.b-warn{background:#fef3c7;color:#92400e}.b-bad{background:#fee2e2;color:#991b1b}
.b-unk{background:#e2e8f0;color:#334155}.b-info{background:#dbeafe;color:#1e40af}.b-sim{background:#ede9fe;color:#5b21b6}
pre{background:#0d1726;color:#d7e6f5;border-radius:10px;padding:13px;overflow:auto;font-size:12.5px;line-height:1.55}
.btn{background:#ff7a1a;color:#fff;border:0;padding:8px 15px;border-radius:9px;font-weight:700;cursor:pointer}
.btn2{background:#fff;border:1px solid #cbd5e1;padding:7px 13px;border-radius:9px;font-weight:700;cursor:pointer}
input,select,textarea{width:100%;padding:8px 10px;border:1px solid #cbd5e1;border-radius:8px;font-size:13px;margin:3px 0 10px}
label{font-size:12px;font-weight:700;color:#475569}.grid2{display:grid;grid-template-columns:1fr 1fr;gap:13px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}.side{display:none}}
.page{display:none}.page.on{display:block}code{background:#eef2f7;padding:1px 5px;border-radius:5px;font-size:12.5px}
.flow{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}.box{flex:1;min-width:140px;background:#f8fafc;border:1.5px solid #cbd5e1;border-radius:11px;padding:11px;text-align:center}
.box.hot{border-color:#ff7a1a;background:#fff7ed}.box b{display:block}.box span{font-size:11.5px;color:#64748b}.arr{align-self:center;color:#ff7a1a;font-weight:800;font-size:19px}
.note{background:#fff7ed;border:1px solid #fed7aa;border-radius:10px;padding:11px 13px;font-size:13px;margin:10px 0}
#login{max-width:380px;margin:9vh auto}
</style></head><body>
<div id="login" class="panel" style="display:none">
  <div class="logo" style="color:#16202e">Forge<span style="color:#ff7a1a">CTM</span></div>
  <p class="muted">M1 — templates + render. Sign in (API auth required; open ≠ unauthenticated).</p>
  <label>Username</label><input id="lu" value="admin">
  <label>Password</label><input id="lp" type="password">
  <button class="btn" onclick="login()">Sign in</button> <span id="lerr" class="muted"></span>
  <p class="muted">First run: admin/admin unless FORGECTM_ADMIN_PASSWORD was set — change it in Settings.</p>
</div>
<div class="app" id="app" style="display:none">
<aside class="side">
  <div class="logo">Forge<span>CTM</span></div>
  <div class="sub">Configuration Template Management<br>M1 · templates + render<br>serve = GUI+API · serve --no-ui = API only</div>
  <nav class="nav" id="nav"></nav>
  <div class="sub" style="margin-top:16px" id="who"></div>
  <button class="btn2" onclick="logout()">Sign out</button>
</aside>
<main class="main">
  <div class="strip" id="strip">loading status…</div>
  <h1 id="title">Overview</h1><div class="muted" id="subtitle"></div>
  <section class="page" id="p-overview"></section>
  <section class="page" id="p-devices"></section>
  <section class="page" id="p-templates"></section>
  <section class="page" id="p-render"></section>
  <section class="page" id="p-variables"></section>
  <section class="page" id="p-capability"></section>
  <section class="page" id="p-api"></section>
  <section class="page" id="p-audit"></section>
  <section class="page" id="p-settings"></section>
  <section class="page" id="p-placeholder"></section>
  <p class="muted">ForgeCTM M1 · no device contact · secrets by reference only · UNKNOWN never compliant</p>
</main></div>
<script>
let token=localStorage.getItem('fctm_token')||'';
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function api(path,method='GET',body){const r=await fetch(path,{method,headers:{'Authorization':'Bearer '+token,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});
 const t=await r.text();let j;try{j=JSON.parse(t)}catch{j={raw:t}} if(!r.ok) throw {status:r.status,...j}; return j}
async function login(){try{const j=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:$('lu').value,password:$('lp').value})}).then(r=>r.json());
 if(!j.token) throw j; token=j.token;localStorage.setItem('fctm_token',token);boot();
 if(j.must_change_password) alert('Default password in use — change it in Settings & Auth.')}catch(e){$('lerr').textContent=e.error||'login failed'}}
function logout(){token='';localStorage.removeItem('fctm_token');location.reload()}
const NAV=[['Operations',[['overview','Overview'],['devices','Devices'],['placeholder:Drift:M2','Drift','M2'],['placeholder:Executions:M4','Executions','M4']]],
['Configuration',[['templates','Templates'],['render','Render Preview'],['variables','Variables'],['placeholder:Backups:M2','Backups','M2'],['placeholder:Push Plans:M4','Push Plans','M4']]],
['Assurance',[['capability','Capability Matrix'],['placeholder:Compliance:M3','Compliance','M3']]],
['Provisioning',[['placeholder:Day-0 ZTP:M5','Day-0 ZTP','M5']]],
['Platform',[['api','API Explorer'],['audit','Audit'],['settings','Settings & Auth']]]];
let current='overview';
function buildNav(){$('nav').innerHTML=NAV.map(([g,items])=>`<div class="grp">${g}</div>`+items.map(([p,label,m])=>
 `<button data-p="${p}" class="${p===current?'on':''}" onclick="go('${p}')">${label}${m?`<span class="m">${m}</span>`:''}</button>`).join('')).join('')}
async function strip(){try{const h=await api('/api/health');
 $('strip').innerHTML=`<span>API <b class="ok">● ok</b></span><span>DB <b>sqlite-wal</b></span><span>Mode <b>${esc(h.mode)}</b></span><span>Templates <b>${h.templates}</b></span><span>Devices <b>${h.devices}</b></span><span>Renders <b>${h.renders}</b></span><span>Collection <b class="unk">not in M1 (M2)</b></span><span>Compliance <b class="unk">UNKNOWN — not in M1 (M3)</b></span>`}catch(e){$('strip').textContent='status unavailable: '+(e.error||e.status)}}
async function go(p){current=p;buildNav();document.querySelectorAll('.page').forEach(e=>e.classList.remove('on'));strip();
 if(p.startsWith('placeholder:')){const[,name,m]=p.split(':');$('title').textContent=name;
  $('subtitle').textContent='Honest placeholder — not implemented in M1.';
  $('p-placeholder').classList.add('on');
  $('p-placeholder').innerHTML=`<div class="panel"><h2>${esc(name)} — ${esc(m)}</h2><p>This arrives in milestone ${esc(m)} (owner-gated). M1 does no device contact: no collection, backup, drift, compliance, push, or ZTP. Nothing here is fake data presented as real.</p></div>`;return}
 $('p-'+p).classList.add('on');$('title').textContent=p[0].toUpperCase()+p.slice(1);
 try{await PAGES[p]()}catch(e){$('p-'+p).innerHTML=`<div class="panel"><span class="badge b-bad">ERROR ${e.status||''}</span> ${esc(e.error||JSON.stringify(e))}</div>`}}
const badgeState=s=>({device_verified:'b-ok',generated:'b-sim',partial:'b-warn',unsupported:'b-bad',unknown:'b-unk'}[s]||'b-unk');
const PAGES={
async overview(){$('subtitle').textContent='Middle layer only — ForgeSoT has the data, RunForge runs the push, ForgeCTM owns templates and intended config.';
 const h=await api('/api/health');
 $('p-overview').innerHTML=`<div class="flow"><div class="box"><b>ForgeSoT</b><span>data (import JSON in M1,<br>no live connection yet)</span></div><div class="arr">→</div>
 <div class="box hot"><b>ForgeCTM M1</b><span>templates · variables · render<br>redacted intended config · diff</span></div><div class="arr">→</div>
 <div class="box"><b>RunForge</b><span>approval · push · rollback<br>(M4, not in M1)</span></div><div class="arr">→</div>
 <div class="box"><b>Devices</b><span>no contact in M1</span></div></div>
 <div class="cards"><div class="card"><div class="n">${h.templates}</div><div class="l">Templates</div></div>
 <div class="card"><div class="n">${h.devices}</div><div class="l">Device records</div></div>
 <div class="card"><div class="n">${h.renders}</div><div class="l">Stored renders (redacted)</div></div>
 <div class="card"><div class="n">UNKNOWN</div><div class="l">Compliance — not measured in M1, never shown compliant</div></div></div>
 <div class="note"><b>M1 scope:</b> templates + layered variables + render preview + diff vs supplied baseline. Capability matrix ${esc(h.capability_matrix_version)} migrated from intent-to-config; generated ≠ device-verified.</div>`},
async devices(){$('subtitle').textContent='Standalone records / ForgeSoT-shaped import. No live ForgeSoT connection in M1.';
 const j=await api('/api/devices');
 $('p-devices').innerHTML=`<div class="panel"><h2>Devices</h2><table><tr><th>Name</th><th>Site / Country</th><th>Role</th><th>Vendor / OS</th><th>Mgmt IP</th><th>Tags</th><th>Source</th></tr>
 ${j.devices.map(d=>`<tr><td><b>${esc(d.name)}</b></td><td>${esc(d.site)} / ${esc(d.country)}</td><td>${esc(d.role)}</td><td>${esc(d.vendor)} ${esc(d.os_family)}</td><td>${esc(d.mgmt_ip)}</td><td>${esc((d.tags||[]).join(', '))}</td><td><span class="badge b-info">${esc(d.source)}</span></td></tr>`).join('')||'<tr><td colspan=7 class="muted">No devices yet — add one below or import ForgeSoT JSON via API.</td></tr>'}</table></div>
 <div class="panel"><h2>Add / update device</h2><div class="grid2"><div>
 <label>Name</label><input id="dName"><label>Site</label><input id="dSite"><label>Country</label><input id="dCountry"><label>Role</label><input id="dRole"></div><div>
 <label>Vendor</label><input id="dVendor" placeholder="Arista"><label>OS family</label><input id="dOs" placeholder="EOS"><label>Mgmt IP</label><input id="dIp"><label>Tags (comma)</label><input id="dTags"></div></div>
 <button class="btn" onclick="addDevice()">Save device</button></div>`},
async templates(){$('subtitle').textContent='Jinja2-compatible (minijinja subset), versioned, secrets by vault reference only.';
 const j=await api('/api/templates');
 $('p-templates').innerHTML=`<div class="panel"><h2>Templates</h2><table><tr><th>Name</th><th>Vendor</th><th>Version</th><th>Selector</th><th>Features</th><th></th></tr>
 ${j.templates.map(t=>`<tr><td><b>${esc(t.name)}</b><br><span class="muted">${esc(t.description)}</span></td><td>${esc(t.vendor)} ${esc(t.os_family)}</td><td>v${t.latest_version}</td><td><code>${esc(JSON.stringify(t.selector))}</code></td><td>${esc((t.features||[]).join(', '))}</td>
 <td><button class="btn2" onclick="validateTpl(${t.id})">Validate</button></td></tr>`).join('')||'<tr><td colspan=6 class="muted">No templates yet.</td></tr>'}</table><div id="valOut"></div></div>
 <div class="panel"><h2>Create template</h2><div class="grid2"><div>
 <label>Name</label><input id="tName"><label>Vendor</label><input id="tVendor" placeholder="Arista"><label>OS family</label><input id="tOs" placeholder="EOS">
 <label>Selector JSON</label><input id="tSel" value='{"role":"leaf"}'><label>Features (comma, capability-checked)</label><input id="tFeat" value="interfaces, vlans"></div>
 <div><label>Body — secret("vault://path", version=N) for secrets</label><textarea id="tBody" rows="11">hostname {{ device.name }}
!
interface Management1
   ip address {{ device.mgmt_ip | ip_address }}/{{ device.mgmt_ip | ip_prefixlen }}
ntp server {{ ntp_server }}
snmp-server community {{ secret("vault://network/snmp/ro", version=3) }} ro</textarea></div></div>
 <button class="btn" onclick="createTpl()">Create template</button> <span id="tMsg" class="muted"></span></div>`},
async render(){$('subtitle').textContent='Redacted intended config + diff vs supplied baseline. No device contact.';
 const [t,d]=await Promise.all([api('/api/templates'),api('/api/devices')]);
 $('p-render').innerHTML=`<div class="panel"><h2>Render preview</h2><div class="grid2"><div>
 <label>Template</label><select id="rTpl">${t.templates.map(x=>`<option value="${x.id}">${esc(x.name)} v${x.latest_version}</option>`).join('')}</select>
 <label>Device</label><select id="rDev">${d.devices.map(x=>`<option value="${x.id}">${esc(x.name)} (${esc(x.vendor)} ${esc(x.os_family)})</option>`).join('')}</select>
 <label>Extra vars JSON (preview override)</label><textarea id="rExtra" rows="3">{}</textarea>
 <button class="btn" onclick="doRender()">Render</button></div>
 <div><label>Baseline config (optional, for diff — stored redacted only if saved via API)</label><textarea id="rBase" rows="8" placeholder="paste running-config baseline"></textarea></div></div>
 <div id="rOut"></div></div>`},
async variables(){$('subtitle').textContent='Layered global → site → role → device. Plaintext secrets rejected; use {"$secret_ref":"vault://…","version":N}.';
 const j=await api('/api/variables');
 $('p-variables').innerHTML=`<div class="panel"><h2>Variable layers</h2><table><tr><th>Scope</th><th>Key</th><th>Vars</th><th>Updated by</th></tr>
 ${j.layers.map(l=>`<tr><td>${esc(l.scope_type)}</td><td>${esc(l.scope_key||'—')}</td><td><code>${esc(JSON.stringify(l.vars))}</code></td><td>${esc(l.updated_by)}</td></tr>`).join('')||'<tr><td colspan=4 class="muted">No layers yet.</td></tr>'}</table></div>
 <div class="panel"><h2>Set layer</h2><label>Scope</label><select id="vScope"><option>global</option><option>site</option><option>role</option><option>device</option></select>
 <label>Key (site/role/device name; global: -)</label><input id="vKey" value="-">
 <label>Vars JSON</label><textarea id="vVars" rows="4">{"ntp_server":"10.20.0.10"}</textarea>
 <button class="btn" onclick="putVars()">Save layer</button> <span id="vMsg" class="muted"></span></div>`},
async capability(){$('subtitle').textContent='Migrated from intent-to-config — single authoritative source, labels preserved, nothing promoted.';
 const m=await api('/api/capability-matrix');
 $('p-capability').innerHTML=`<div class="note">Matrix <b>${esc(m.matrix_version)}</b> · ${esc(m.provenance.migration)}<br>${esc(m.provenance.label_rule)}</div>`+
 Object.entries(m.plugins).map(([name,p])=>`<div class="panel"><h2>${esc(name)} <span class="muted">${esc(p.target.vendor)}/${esc(p.target.os_family)} · plugin ${esc(p.plugin_version)}</span></h2>
 <table><tr><th>Feature</th><th>State</th><th>Notes</th></tr>
 ${p.features.map(f=>`<tr><td>${esc(f.feature)}</td><td><span class="badge ${badgeState(f.state)}">${esc(f.state)}</span></td><td class="muted">${esc(f.notes||'')}</td></tr>`).join('')}</table></div>`).join('')},
async api(){$('subtitle').textContent='GUI is only an API client. Same API in serve and serve --no-ui; --no-ui disables the browser UI, not the API.';
 const spec=await api('/api/openapi.json');
 const rows=Object.entries(spec.paths).flatMap(([path,methods])=>Object.entries(methods).map(([m,v])=>
  `<tr><td><b>${m.toUpperCase()}</b></td><td><code>${esc(path)}</code></td><td>${esc(v.summary)}</td></tr>`)).join('');
 $('p-api').innerHTML=`<div class="panel"><h2>API Explorer — ${Object.keys(spec.paths).length} paths</h2>
 <pre>curl -H "Authorization: Bearer $TOKEN" localhost:8640/api/health
curl -H "Authorization: Bearer $TOKEN" -X POST localhost:8640/api/render \\
  -d '{"template_id":1,"device_id":1}'</pre>
 <table><tr><th>Method</th><th>Endpoint</th><th>What</th></tr>${rows}</table>
 <p class="muted">OpenAPI: <code>/api/openapi.json</code> · docs: <code>/api/docs</code> · auth on every route except login.</p></div>`},
async audit(){$('subtitle').textContent='Every action with actor identity.';
 const j=await api('/api/audit?limit=100');
 $('p-audit').innerHTML=`<div class="panel"><h2>Audit</h2><table><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr>
 ${j.audit.map(a=>`<tr><td>${new Date(a.created*1000).toLocaleString()}</td><td><b>${esc(a.actor)}</b></td><td>${esc(a.action)}</td><td>${esc(a.target)}</td><td><code>${esc(JSON.stringify(a.detail))}</code></td></tr>`).join('')}</table></div>`},
async settings(){$('subtitle').textContent='Auth, tokens, mode.';
 const me=await api('/api/auth/me');const tk=await api('/api/tokens');
 $('p-settings').innerHTML=`<div class="panel"><h2>Signed in</h2><p><b>${esc(me.username)}</b> · role ${esc(me.role)} · via ${esc(me.via)}</p>
 <p class="muted">Modes: <code>forgectm serve</code> GUI+API · <code>forgectm serve --no-ui</code> API only (UI 404). Loopback bind by default; auth on every API route.</p></div>
 <div class="grid2"><div class="panel"><h2>Change password</h2>
 <label>Current</label><input id="pwOld" type="password"><label>New (≥8)</label><input id="pwNew" type="password">
 <button class="btn" onclick="changePw()">Change</button> <span id="pwMsg" class="muted"></span></div>
 <div class="panel"><h2>API tokens</h2><table><tr><th>Name</th><th>Created</th><th>Last used</th></tr>
 ${tk.tokens.map(t=>`<tr><td>${esc(t.name)}</td><td>${new Date(t.created*1000).toLocaleString()}</td><td>${t.last_used?new Date(t.last_used*1000).toLocaleString():'never'}</td></tr>`).join('')||'<tr><td colspan=3 class="muted">None</td></tr>'}</table>
 <label>New token name</label><input id="tkName" value="cli"><button class="btn" onclick="makeToken()">Create token</button><div id="tkOut"></div></div></div>`}
};
async function addDevice(){try{await api('/api/devices','POST',{name:$('dName').value,site:$('dSite').value,country:$('dCountry').value,role:$('dRole').value,vendor:$('dVendor').value,os_family:$('dOs').value,mgmt_ip:$('dIp').value,tags:$('dTags').value.split(',').map(s=>s.trim()).filter(Boolean)});go('devices')}catch(e){alert(e.error||JSON.stringify(e))}}
async function createTpl(){try{await api('/api/templates','POST',{name:$('tName').value,vendor:$('tVendor').value,os_family:$('tOs').value,selector:JSON.parse($('tSel').value||'{}'),features:$('tFeat').value.split(',').map(s=>s.trim()).filter(Boolean),body:$('tBody').value});go('templates')}catch(e){$('tMsg').textContent=(e.error||'')+' '+JSON.stringify(e.issues||'')}}
async function validateTpl(id){try{const j=await api(`/api/templates/${id}/validate`,'POST',{});
 $('valOut').innerHTML=`<div class="note">Syntax <b>${j.syntax_valid?'valid':'INVALID'}</b> · capability-validated <b>${j.capability_validated}</b> (distinct!) · missing vars: ${esc(j.missing_variables.join(', ')||'none')} · secret refs: ${j.secret_refs.length}<pre>${esc(JSON.stringify(j,null,2))}</pre></div>`}catch(e){alert(e.error||JSON.stringify(e))}}
async function doRender(){try{const body={template_id:+$('rTpl').value,device_id:+$('rDev').value,extra_vars:JSON.parse($('rExtra').value||'{}')};
 if($('rBase').value.trim())body.baseline_text=$('rBase').value;
 const j=await api('/api/render','POST',body);const r=j.renders[0];
 $('rOut').innerHTML=`<h2 style="margin-top:14px">Rendered (redacted) — ${esc(r.device)} <span class="badge b-info">hash ${esc(r.hash.slice(0,12))}…</span>
 <span class="badge ${r.capability_validated?'b-ok':'b-bad'}">capability ${r.capability_validated?'validated':'NOT validated'}</span></h2>
 <pre>${esc(r.redacted_text)}</pre>
 ${r.diff?`<h2>Diff vs baseline (+${r.diff.added} / −${r.diff.removed}, ${r.diff.non_diffable_lines} non-diffable)</h2><pre>${r.diff.lines.map(l=>(l.type==='add'?'+ ':l.type==='remove'?'- ':'  ')+esc(l.text)).join('\n')}</pre>`:''}
 <p class="muted">Secret refs: ${esc(JSON.stringify(r.secret_refs))}</p>`}catch(e){$('rOut').innerHTML=`<div class="note"><span class="badge b-bad">RENDER FAILED LOUDLY</span><pre>${esc(JSON.stringify(e,null,2))}</pre></div>`}}
async function putVars(){try{await api(`/api/variables/${$('vScope').value}/${encodeURIComponent($('vKey').value||'-')}`,'PUT',{vars:JSON.parse($('vVars').value)});go('variables')}catch(e){$('vMsg').textContent=(e.error||'')+' '+JSON.stringify(e.issues||'')}}
async function changePw(){try{await api('/api/auth/change-password','POST',{current_password:$('pwOld').value,new_password:$('pwNew').value});$('pwMsg').textContent='changed ✓'}catch(e){$('pwMsg').textContent=e.error||'failed'}}
async function makeToken(){try{const j=await api('/api/tokens','POST',{name:$('tkName').value});
 $('tkOut').innerHTML=`<div class="note">Shown once — store in your vault:<pre>${esc(j.token)}</pre></div>`}catch(e){alert(e.error||JSON.stringify(e))}}
async function boot(){if(!token){$('login').style.display='';return}
 try{const me=await api('/api/auth/me');$('login').style.display='none';$('app').style.display='';
 $('who').textContent=me.username+' · '+me.role;buildNav();go('overview')}
 catch(e){token='';localStorage.removeItem('fctm_token');$('login').style.display=''}}
boot();
</script></body></html>"#;
