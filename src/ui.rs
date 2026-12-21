//! Embedded GUI (no CDN). M5 screens incl. Day-0 ZTP enrollment
//! (default-off). GUI is only an
//! API client — every action is /api/*. Approval != execution != verified.

pub const INDEX_HTML: &str = r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ForgeCTM — Configuration Template Management (M5)</title>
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
.banner-bad{background:#fef2f2;border-color:#fecaca}.banner-sim{background:#f5f3ff;border-color:#ddd6fe}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0;align-items:center}a{color:#c2410c}
#login{max-width:380px;margin:9vh auto}
</style></head><body>
<div id="login" class="panel" style="display:none">
  <div class="logo" style="color:#16202e">Forge<span style="color:#ff7a1a">CTM</span></div>
  <p class="muted">M5 — templates, collection, backup, drift, compliance, advisory remediation, push plans via RunForge, Day-0 ZTP default-off. Sign in (API auth required; open ≠ unauthenticated).</p>
  <label>Username</label><input id="lu" value="admin">
  <label>Password</label><input id="lp" type="password">
  <button class="btn" onclick="login()">Sign in</button> <span id="lerr" class="muted"></span>
  <p class="muted">First run: admin/admin unless FORGECTM_ADMIN_PASSWORD was set — change it in Settings.</p>
</div>
<div class="app" id="app" style="display:none">
<aside class="side">
  <div class="logo">Forge<span>CTM</span></div>
  <div class="sub">Configuration Template Management<br>M5 · templates · collection · backup · drift · compliance · push via RunForge · ZTP<br>serve = GUI+API · serve --no-ui = API only</div>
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
  <section class="page" id="p-drift"></section>
  <section class="page" id="p-compliance"></section>
  <section class="page" id="p-remediation"></section>
  <section class="page" id="p-backups"></section>
  <section class="page" id="p-pushplans"></section>
  <section class="page" id="p-executions"></section>
  <section class="page" id="p-ztp"></section>
  <section class="page" id="p-placeholder"></section>
  <p class="muted">ForgeCTM M5 · read-only collection (default-off) · encrypted backups · compliance UNKNOWN never PASS · remediation advisory until an approved push plan · push only via RunForge, never direct SSH · approval ≠ execution ≠ verified · ZTP default-off, serial = enrollment-by-claim</p>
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
const NAV=[['Operations',[['overview','Overview'],['devices','Devices'],['drift','Drift'],['executions','Executions']]],
['Configuration',[['templates','Templates'],['render','Render Preview'],['variables','Variables'],['backups','Backups'],['pushplans','Push Plans']]],
['Assurance',[['compliance','Compliance'],['remediation','Remediation Plans'],['capability','Capability Matrix']]],
['Provisioning',[['ztp','Day-0 ZTP','M5']]],
['Platform',[['api','API Explorer'],['audit','Audit'],['settings','Settings & Auth']]]];
let current='overview';
const TITLES={pushplans:'Push Plans',executions:'Executions',api:'API Explorer',render:'Render Preview',capability:'Capability Matrix',remediation:'Remediation Plans',settings:'Settings & Auth',ztp:'Day-0 ZTP'};
function buildNav(){$('nav').innerHTML=NAV.map(([g,items])=>`<div class="grp">${g}</div>`+items.map(([p,label,m])=>
 `<button data-p="${p}" class="${p===current?'on':''}" onclick="go('${p}')">${label}${m?`<span class="m">${m}</span>`:''}</button>`).join('')).join('')}
async function strip(){try{const h=await api('/api/health');
 const dc=Object.fromEntries((h.drift_latest_by_state||[]).map(r=>[r.state,r.n]));
 $('strip').innerHTML=`<span>API <b class="ok">● ok</b></span><span>DB <b>sqlite-wal</b></span><span>Mode <b>${esc(h.mode)}</b></span><span>Devices <b>${h.devices}</b></span><span>Collection on <b>${h.collection_enabled_devices}</b></span><span>Backups <b>${h.backups}</b></span><span>Drift <b class="warn">${dc.DRIFT||0}</b></span><span>UNKNOWN <b class="unk">${(dc.UNKNOWN||0)+(dc.STALE||0)+(dc.UNSUPPORTED||0)}</b></span><span>Backup key <b class="${h.backup_key_configured?'ok':'warn'}">${h.backup_key_configured?'configured':'MISSING'}</b></span><span>Compliance PASS <b class="ok">${(h.compliance_latest_by_effective_state||{}).PASS||0}</b> FAIL <b class="warn">${(h.compliance_latest_by_effective_state||{}).FAIL||0}</b> UNKNOWN <b class="unk">${((h.compliance_latest_by_effective_state||{}).UNKNOWN||0)+((h.compliance_latest_by_effective_state||{}).STALE||0)+((h.compliance_latest_by_effective_state||{}).UNSUPPORTED||0)}</b> WAIVED <b>${(h.compliance_latest_by_effective_state||{}).WAIVED||0}</b></span><span>Pending approvals <b class="${h.pending_approvals?'warn':''}">${h.pending_approvals??'—'}</b></span><span>Active executions <b>${h.active_executions??'—'}</b></span><span>RunForge <b class="${h.runforge_configured===true?'ok':h.runforge_configured===false?'warn':'unk'}">${h.runforge_configured===true?'configured':h.runforge_configured===false?'NOT configured':'unknown'}</b></span><span>ZTP <b class="${h.ztp_enabled?'warn':'unk'}">${h.ztp_enabled?'ON':'OFF (default)'}</b> pending claims <b class="${h.ztp_pending_claims?'warn':''}">${h.ztp_pending_claims??'—'}</b>${h.ztp_alerts_24h?' alerts <b class="warn">'+h.ztp_alerts_24h+'</b>':''}</span>`}catch(e){$('strip').textContent='status unavailable: '+(e.error||e.status)}}
async function go(p){current=p;buildNav();document.querySelectorAll('.page').forEach(e=>e.classList.remove('on'));strip();
 if(p.startsWith('placeholder:')){const[,name,m]=p.split(':');$('title').textContent=name;
  $('subtitle').textContent='Honest placeholder — not implemented in M4.';
  $('p-placeholder').classList.add('on');
  $('p-placeholder').innerHTML=`<div class="panel"><h2>${esc(name)} — ${esc(m)}</h2><p>This arrives in milestone ${esc(m)} (owner-gated). M4 does templates, read-only collection, encrypted backup, drift, compliance, advisory remediation and push via RunForge only: no ZTP yet. Nothing here is fake data presented as real.</p></div>`;return}
 $('p-'+p).classList.add('on');$('title').textContent=TITLES[p]||(p[0].toUpperCase()+p.slice(1));
 try{await PAGES[p]()}catch(e){$('p-'+p).innerHTML=`<div class="panel"><span class="badge b-bad">ERROR ${e.status||''}</span> ${esc(e.error||JSON.stringify(e))}</div>`}}
const badgeState=s=>({device_verified:'b-ok',generated:'b-sim',partial:'b-warn',unsupported:'b-bad',unknown:'b-unk'}[s]||'b-unk');
const fmtTime=v=>{if(v===null||v===undefined||v==='')return '—';const n=(typeof v==='number'||/^\d+$/.test(String(v)))?Number(v)*1000:Date.parse(v);return isNaN(n)?esc(v):new Date(n).toLocaleString()};
const shortHash=v=>v?esc(String(v).slice(0,16))+'…':'—';
const detailText=v=>v===null||v===undefined?'':typeof v==='string'?v:JSON.stringify(v);
const planBadge=s=>({approved:'b-ok',completed:'b-ok',succeeded:'b-ok',success:'b-ok',verified:'b-ok',rejected:'b-bad',failed:'b-bad',error:'b-bad',cancelled:'b-unk',canceled:'b-unk',expired:'b-unk',rolled_back:'b-warn',partially_failed:'b-warn',partial:'b-warn',pending_approval:'b-warn',awaiting_approval:'b-warn',approval_requested:'b-warn',pending:'b-warn',running:'b-info',executing:'b-info',submitted:'b-info',in_progress:'b-info',simulated:'b-sim',draft:'b-unk'}[String(s||'').toLowerCase()]||'b-unk');
const capBadge=s=>{const k=String(s||'').toLowerCase();return k.includes('simulat')||k.includes('fixture')?'b-sim':k.includes('device_verified')?'b-ok':k.includes('unsupported')?'b-bad':k.includes('partial')||k.includes('generated')?'b-warn':'b-unk'};
const waveCount=p=>p.wave_count??((p.targets||[]).length?new Set((p.targets||[]).map(t=>t.wave??0)).size:'—');
const targetCount=p=>p.target_count??((p.targets||[]).length||'—');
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
 <div class="panel"><h2>Day-0 ZTP (M5, default-off)</h2>
 <p>Endpoint: ${z.enabled?'<span class="badge b-warn">ENABLED</span>':'<span class="badge b-unk">OFF (default)</span>'} <span class="muted">${esc(z.enabled_source||'')}</span><br>
 HTTPS bootstrap: <span class="muted">${esc((z.transport||{}).https||'')}</span></p>
 <div class="note banner-bad"><b>Plain HTTP bootstrap is NOT secure.</b> ${esc((z.transport||{}).warning||'')}</div>
 <div class="grid2"><div>
 <label><input type="checkbox" id="zEnabled" ${z.enabled?'checked':''} style="width:auto"> ZTP endpoint enabled</label><br>
 <label><input type="checkbox" id="zHttpAck" ${z.http_ack_isolated_network?'checked':''} style="width:auto"> I acknowledge plain HTTP only on an isolated provisioning network (not secure)</label>
 <label>Token TTL secs</label><input id="zTtl" type="number" value="${z.token_ttl_secs??900}"></div><div>
 <label>Rate limit per IP / min</label><input id="zRateIp" type="number" value="${z.rate_limit_per_ip_per_min??30}">
 <label>Rate limit global / min</label><input id="zRateG" type="number" value="${z.rate_limit_global_per_min??120}"></div></div>
 <button class="btn" onclick="saveZtpSettings()">Save ZTP settings (admin)</button> <span id="zMsg" class="muted"></span></div>
 <div class="grid2"><div class="panel"><h2>Change password</h2>
 <label>Current</label><input id="pwOld" type="password"><label>New (≥8)</label><input id="pwNew" type="password">
 <button class="btn" onclick="changePw()">Change</button> <span id="pwMsg" class="muted"></span></div>
 <div class="panel"><h2>API tokens</h2><table><tr><th>Name</th><th>Created</th><th>Last used</th></tr>
 ${tk.tokens.map(t=>`<tr><td>${esc(t.name)}</td><td>${new Date(t.created*1000).toLocaleString()}</td><td>${t.last_used?new Date(t.last_used*1000).toLocaleString():'never'}</td></tr>`).join('')||'<tr><td colspan=3 class="muted">None</td></tr>'}</table>
 <label>New token name</label><input id="tkName" value="cli"><button class="btn" onclick="makeToken()">Create token</button><div id="tkOut"></div></div></div>`},
async overview(){$('subtitle').textContent='Middle layer only — ForgeSoT has the data, RunForge runs the push, ForgeCTM owns templates, backup and drift.';
 const h=await api('/api/health');const dc=Object.fromEntries((h.drift_latest_by_state||[]).map(r=>[r.state,r.n]));
 $('p-overview').innerHTML=`<div class="flow"><div class="box"><b>ForgeSoT</b><span>data (import JSON,<br>no live connection yet)</span></div><div class="arr">→</div>
 <div class="box hot"><b>ForgeCTM M5</b><span>templates · render · collection · backup ·<br>drift · compliance · push plans · ZTP</span></div><div class="arr">→</div>
 <div class="box"><b>RunForge</b><span>executes approved push plans · rollback<br>approval ≠ execution ≠ verified</span></div><div class="arr">→</div>
 <div class="box"><b>Devices</b><span>SSH show only (default-off);<br>push only via RunForge, never direct</span></div></div>
 ${h.backup_key_configured?'':'<div class="note"><span class="badge b-bad">BACKUP KEY MISSING</span> '+esc(h.backup_key_error||'')+'</div>'}
 <div class="cards"><div class="card"><div class="n">${h.devices}</div><div class="l">Device records</div></div>
 <div class="card"><div class="n">${h.collection_enabled_devices}</div><div class="l">Collection enabled (default-off)</div></div>
 <div class="card"><div class="n">${h.backups}</div><div class="l">Encrypted backups</div></div>
 <div class="card"><div class="n">${dc.DRIFT||0}</div><div class="l">Devices with drift</div></div>
 <div class="card"><div class="n">${(dc.UNKNOWN||0)+(dc.STALE||0)+(dc.UNSUPPORTED||0)}</div><div class="l">UNKNOWN / STALE / UNSUPPORTED — never PASS</div></div>
 <div class="card"><div class="n">${(h.compliance_latest_by_effective_state||{}).FAIL||0} FAIL</div><div class="l">Compliance failures (latest per rule/device); UNKNOWN never PASS</div></div>
 <div class="card"><div class="n">${h.pending_approvals??'—'}</div><div class="l">Push plans pending approval</div></div>
 <div class="card"><div class="n">${h.active_executions??'—'}</div><div class="l">Active RunForge executions</div></div>
 <div class="card"><div class="n">${h.runforge_configured===true?'configured':h.runforge_configured===false?'NOT configured':'unknown'}</div><div class="l">RunForge — push executor (Settings &amp; Auth)</div></div></div>
 <div class="card"><div class="n">${h.ztp_pending_claims??'—'}</div><div class="l">ZTP claims pending owner confirm (endpoint ${h.ztp_enabled?'ON':'OFF default'})</div></div></div>
 <div class="note"><b>M5 scope:</b> M1–M4 plus Day-0 ZTP enrollment (default-off, owner-confirm first claim, single-use serial-bound token). Push plans executed only via RunForge — simulate → request approval → approve → submit → poll → post-check verify, with rollback. <b>Approval ≠ execution ≠ verified.</b> Remediation stays advisory until it becomes an approved push plan. Capability labels stay honest: simulated_fixture_tested is not device-verified.</div>`},
async devices(){$('subtitle').textContent='Collection is default-off per device. Click a device for detail, collection config, backups and drift.';
 const j=await api('/api/devices');
 const stBadge=d=>d.collection_enabled?(d.last_collection_status==='ok'?'<span class="badge b-ok">COLLECTED</span>':d.last_collection_status==='failed'?'<span class="badge b-bad">FAILED</span>':'<span class="badge b-warn">ENABLED, NOT COLLECTED</span>'):'<span class="badge b-unk">OFF (default)</span>';
 $('p-devices').innerHTML=`<div class="panel"><h2>Devices</h2><table><tr><th>Name</th><th>Site</th><th>Role</th><th>Vendor / OS</th><th>Mgmt / SSH</th><th>Collection</th><th>Last collected</th></tr>
 ${j.devices.map(d=>`<tr><td><a href="#" onclick="deviceDetail(${d.id});return false"><b>${esc(d.name)}</b></a></td><td>${esc(d.site)}</td><td>${esc(d.role)}</td><td>${esc(d.vendor)} ${esc(d.os_family)}</td><td>${esc(d.ssh_host||d.mgmt_ip)}:${d.ssh_port}</td><td>${stBadge(d)}</td><td>${d.last_collection_at?new Date(d.last_collection_at*1000).toLocaleString():'never'}</td></tr>`).join('')||'<tr><td colspan=7 class="muted">No devices yet — add one below or import ForgeSoT JSON via API.</td></tr>'}</table>
 <div id="devDetail"></div></div>
 <div class="panel"><h2>Add / update device</h2><div class="grid2"><div>
 <label>Name</label><input id="dName"><label>Site</label><input id="dSite"><label>Country</label><input id="dCountry"><label>Role</label><input id="dRole"></div><div>
 <label>Vendor</label><input id="dVendor" placeholder="Arista"><label>OS family</label><input id="dOs" placeholder="EOS"><label>Mgmt IP</label><input id="dIp"><label>Tags (comma)</label><input id="dTags"></div></div>
 <button class="btn" onclick="addDevice()">Save device</button></div>`},
async drift(){$('subtitle').textContent='Intended (render) vs actual (latest backup), normalized. Masked regions = UNKNOWN, never PASS.';
 const j=await api('/api/drift');
 const badge=s=>({PASS:'b-ok',DRIFT:'b-warn',UNKNOWN:'b-unk',STALE:'b-warn',UNSUPPORTED:'b-bad'}[s]||'b-unk');
 $('p-drift').innerHTML=`<div class="panel"><h2>Drift — latest per device</h2>
 <table><tr><th>Device</th><th>Vendor</th><th>Collection</th><th>State</th><th>Reason</th><th></th></tr>
 ${j.drift.map(d=>`<tr><td><b>${esc(d.device)}</b></td><td>${esc(d.vendor)} ${esc(d.os_family)}</td>
 <td>${d.collection_enabled?esc(d.collection_status):'<span class="badge b-unk">OFF</span>'}</td>
 <td><span class="badge ${badge(d.state)}">${esc(d.state)}</span></td><td class="muted">${esc(d.reason)}</td>
 <td><button class="btn2" onclick="computeDrift(${d.device_id})">Compute</button></td></tr>`).join('')||'<tr><td colspan=6 class="muted">No devices.</td></tr>'}</table>
 <div id="driftOut"></div></div>`},
async backups(){$('subtitle').textContent='AES-256-GCM encrypted, content-addressed. Raw config never returned; redacted normalized only.';
 const j=await api('/api/backups');
 $('p-backups').innerHTML=`<div class="panel"><h2>Config search (redacted index only)</h2>
 <div style="display:flex;gap:8px"><input id="q" placeholder="e.g. ntp server" style="flex:1"><button class="btn" onclick="doSearch()">Search</button></div>
 <div id="searchOut"></div></div>
 <div class="panel"><h2>Backups</h2><table><tr><th>Device</th><th>Version</th><th>Collected</th><th>By</th><th>Masked</th><th>Pinned</th><th>Actions</th></tr>
 ${j.backups.map(b=>`<tr><td><b>${esc(b.device_name)}</b></td><td>v${b.version}</td><td>${new Date(b.created*1000).toLocaleString()}</td><td>${esc(b.collected_by)}</td><td>${b.masked_regions}</td><td>${b.pinned?'📌':'—'}</td>
 <td><button class="btn2" onclick="viewBackup(${b.id})">View redacted</button> <button class="btn2" onclick="diffBackup(${b.id})">Diff vs prev</button> <button class="btn2" onclick="verifyBackup(${b.id})">Verify restore</button></td></tr>`).join('')||'<tr><td colspan=7 class="muted">No backups yet — enable collection on a device and collect.</td></tr>'}</table>
 <div id="backupOut"></div></div>`},
async settings(){$('subtitle').textContent='Auth, tokens, collection/backup, RunForge push settings.';
 const me=await api('/api/auth/me');const tk=await api('/api/tokens');const cfg=await api('/api/settings');const rf=cfg.runforge||{};const push=cfg.push||{};const z=cfg.ztp||{};const fw=cfg.forgewitness||{};
 $('p-settings').innerHTML=`<div class="panel"><h2>Signed in</h2><p><b>${esc(me.username)}</b> · role ${esc(me.role)} · via ${esc(me.via)}</p>
 <p class="muted">Modes: <code>forgectm serve</code> GUI+API · <code>forgectm serve --no-ui</code> API only (UI 404). Loopback bind by default; auth on every API route.</p></div>
 <div class="panel"><h2>Collection &amp; backup</h2>
 <p>Backup key: ${cfg.backup_key.configured?'<span class="badge b-ok">CONFIGURED</span>':'<span class="badge b-bad">MISSING</span> '+esc(cfg.backup_key.error||'')}</p>
 <p class="muted">${esc(cfg.collection)}<br>${esc(cfg.ssh_transport)}<br>
 Key via <code>FORGECTM_BACKUP_KEY</code> (64 hex) or <code>FORGECTM_BACKUP_PASSPHRASE</code> at startup. Losing it = backups unrecoverable.</p>
 <div class="grid2"><div><label>Staleness TTL (secs)</label><input id="sTtl" type="number" value="${cfg.staleness_ttl_secs}">
 <label>Retention keep newest N</label><input id="sKeepN" type="number" value="${cfg.retention_keep_n}"></div>
 <div><label>Retention keep days (0=forever)</label><input id="sKeepDays" type="number" value="${cfg.retention_keep_days}"></div></div>
 <button class="btn" onclick="saveSettings()">Save (admin)</button> <span id="sMsg" class="muted"></span></div>
 <div class="panel"><h2>RunForge push (M5)</h2>
 <p>RunForge: ${rf.configured?'<span class="badge b-ok">CONFIGURED</span>':'<span class="badge b-warn">NOT CONFIGURED</span> <span class="muted">push plans can be built/approved, but submit needs RunForge</span>'}</p>
 <p class="muted">ForgeCTM never pushes directly — RunForge executes approved push plans. Store only a <b>token reference</b> here (e.g. <code>env:RUNFORGE_TOKEN</code> / <code>vault://…</code>), never the token value.</p>
 <div class="grid2"><div>
 <label>RunForge base URL</label><input id="rfBase" value="${esc(rf.base_url||'')}" placeholder="http://127.0.0.1:…">
 <label>Project ID</label><input id="rfProject" value="${esc(rf.project_id??'')}">
 <label>Template ID</label><input id="rfTemplate" value="${esc(rf.template_id??'')}"></div><div>
 <label>Token ref (never the token value)</label><input id="rfTokenRef" value="${esc(rf.token_ref||'')}" placeholder="env:RUNFORGE_TOKEN">
 <label>Artifact TTL (secs)</label><input id="pushTtl" type="number" value="${esc(push.artifact_ttl_secs??'')}">
 <label><input type="checkbox" id="pushSod" ${push.sod_required?'checked':''} style="width:auto"> Separation of duties required for push approval (server-enforced)</label></div></div>
 <button class="btn" onclick="saveRunForge()">Save RunForge settings (admin)</button> <span id="rfMsg" class="muted"></span></div>
 <div class="panel"><h2>ForgeWitness adapter (optional, mock/fixture-tested)</h2>
 <p>ForgeWitness: ${fw.configured?'<span class="badge b-ok">CONFIGURED</span>':'<span class="badge b-warn">NOT CONFIGURED</span> <span class="muted">plans without a pack use built-in gates only, labelled as such</span>'}</p>
 <p class="muted">Attach a check pack to a push plan: pre-check gates submit, post-check gates complete. UNKNOWN / adapter down blocks — no silent fallback. Evidence by reference only. Service token by <b>env reference only</b> (e.g. <code>env:FORGEWITNESS_TOKEN</code>), never the token value.</p>
 <div class="grid2"><div>
 <label>ForgeWitness base URL</label><input id="fwBase" value="${esc(fw.base_url||'')}" placeholder="http://127.0.0.1:8791"></div><div>
 <label>Token env ref (never the token value)</label><input id="fwTokenRef" value="${esc(fw.token_ref||'')}" placeholder="env:FORGEWITNESS_TOKEN">
 <label>Timeout (secs, 1–60)</label><input id="fwTimeout" type="number" value="${esc(fw.timeout_secs??10)}"></div></div>
 <button class="btn" onclick="saveWitness()">Save ForgeWitness settings (admin)</button> <span id="fwMsg" class="muted"></span></div>
 <div class="grid2"><div class="panel"><h2>Change password</h2>
 <label>Current</label><input id="pwOld" type="password"><label>New (≥8)</label><input id="pwNew" type="password">
 <button class="btn" onclick="changePw()">Change</button> <span id="pwMsg" class="muted"></span></div>
 <div class="panel"><h2>API tokens</h2><table><tr><th>Name</th><th>Created</th><th>Last used</th></tr>
 ${tk.tokens.map(t=>`<tr><td>${esc(t.name)}</td><td>${new Date(t.created*1000).toLocaleString()}</td><td>${t.last_used?new Date(t.last_used*1000).toLocaleString():'never'}</td></tr>`).join('')||'<tr><td colspan=3 class="muted">None</td></tr>'}</table>
 <label>New token name</label><input id="tkName" value="cli"><button class="btn" onclick="makeToken()">Create token</button><div id="tkOut"></div></div></div>`},
async compliance(){$('subtitle').textContent='PASS / FAIL / UNKNOWN / STALE / UNSUPPORTED / WAIVED — UNKNOWN is never compliant, WAIVED is never PASS.';
 const [rules,results,waivers,devices]=await Promise.all([api('/api/compliance/rules'),api('/api/compliance/results'),api('/api/compliance/waivers'),api('/api/devices')]);
 const c=results.counts_by_effective_state||{};
 $('p-compliance').innerHTML=`<div class="cards">
 ${['PASS','FAIL','UNKNOWN','STALE','UNSUPPORTED','WAIVED'].map(k=>`<div class="card"><div class="n">${c[k]||0}</div><div class="l">${k} (latest per rule/device)</div></div>`).join('')}</div>
 <div class="panel"><h2>Results matrix</h2>
 <button class="btn" onclick="evaluateAll()">Evaluate all devices</button> <span id="evalMsg" class="muted"></span>
 <table><tr><th>Device</th><th>Rule</th><th>Severity</th><th>State</th><th>Reason</th><th>Evidence</th></tr>
 ${results.results.map(r=>`<tr><td><b>${esc(r.device_name)}</b></td><td>${esc(r.rule_name)} <span class="muted">v${r.rule_version}</span></td><td>${esc(r.severity)}</td>
 <td><span class="badge ${compBadge(r.effective_state)}">${esc(r.effective_state)}</span>${r.waived?'<br><span class="muted">base '+esc(r.state)+'</span>':''}</td>
 <td class="muted">${esc(r.reason)}</td>
 <td class="muted">${esc((r.evidence.matched_lines||[]).map(m=>m.line).join(' | ')||r.evidence.missing_pattern||'')} masked:${r.evidence.masked_regions}</td></tr>`).join('')||'<tr><td colspan=6 class="muted">No results yet — collect a device, then Evaluate.</td></tr>'}</table></div>
 <div class="panel"><h2>Rules (starter pack = examples, edit or disable)</h2>
 <table><tr><th>Name</th><th>Type</th><th>Severity</th><th>Pattern / value</th><th>Selector</th><th>On</th><th></th></tr>
 ${rules.rules.map(r=>`<tr><td><b>${esc(r.name)}</b>${r.builtin?' <span class="badge b-sim">EXAMPLE</span>':''}<br><span class="muted">${esc(r.description)}</span></td>
 <td>${esc(r.rule_type)}</td><td>${esc(r.severity)}</td>
 <td><code>${esc(r.rule_type==='value_equals'?r.value_key+' = '+r.expected_value:(r.section?r.section+' :: ':'')+r.pattern)}</code>${r.presence_only?' <span class="badge b-unk">presence-only</span>':''}</td>
 <td><code>${esc(JSON.stringify(r.selector))}</code></td><td>${r.enabled?'✓':'—'}</td>
 <td><button class="btn2" onclick="toggleRule(${r.id},${!r.enabled})">${r.enabled?'Disable':'Enable'}</button></td></tr>`).join('')}</table>
 <h3>Create rule</h3><div class="grid2"><div>
 <label>Name</label><input id="crName"><label>Type</label><select id="crType"><option>required</option><option>forbidden</option><option>section_required</option><option>section_forbidden</option><option>value_equals</option></select>
 <label>Severity</label><select id="crSev"><option>critical</option><option>high</option><option selected>medium</option><option>low</option></select>
 <label>Pattern (substring or glob *)</label><input id="crPattern" placeholder="transport input ssh"></div><div>
 <label>Section (section_* only)</label><input id="crSection"><label>Value key (value_equals)</label><input id="crKey" placeholder="ntp server">
 <label>Expected value</label><input id="crVal"><label>Selector JSON</label><input id="crSel" value="{}">
 <label><input type="checkbox" id="crPresence" style="width:auto"> Presence-only (secret/masked lines)</label></div></div>
 <button class="btn" onclick="createRule()">Create rule</button> <span id="crMsg" class="muted"></span></div>
 <div class="panel"><h2>Waivers (always expire; WAIVED ≠ PASS)</h2>
 <table><tr><th>Rule</th><th>Device</th><th>Reason</th><th>Owner</th><th>Expires</th><th>State</th><th></th></tr>
 ${waivers.waivers.map(w=>`<tr><td>${esc(w.rule_name||w.rule_id)}</td><td>${esc(w.device_name||'selector')}</td><td>${esc(w.reason)}</td><td>${esc(w.owner)}</td>
 <td>${new Date(w.expires*1000).toLocaleString()}</td><td><span class="badge ${w.state==='ACTIVE'?'b-warn':'b-unk'}">${esc(w.state)}</span></td>
 <td>${w.state==='ACTIVE'?`<button class="btn2" onclick="revokeWaiver(${w.id})">Revoke</button>`:''}</td></tr>`).join('')||'<tr><td colspan=7 class="muted">No waivers.</td></tr>'}</table>
 <h3>Create waiver</h3><div class="grid2"><div>
 <label>Rule</label><select id="wRule">${rules.rules.map(r=>`<option value="${r.id}">${esc(r.name)}</option>`).join('')}</select>
 <label>Device</label><select id="wDev">${devices.devices.map(d=>`<option value="${d.id}">${esc(d.name)}</option>`).join('')}</select></div><div>
 <label>Reason (required)</label><input id="wReason"><label>Expires in days</label><input id="wDays" type="number" value="30"></div></div>
 <button class="btn" onclick="createWaiver()">Create waiver</button> <span id="wMsg" class="muted"></span></div>`},
async remediation(){$('subtitle').textContent='ADVISORY ONLY — plans are generated, hashed and exported. A remediation plan itself executes nothing — execution happens only via an approved Push Plan submitted to RunForge.';
 const [plans,devices]=await Promise.all([api('/api/remediation-plans'),api('/api/devices')]);
 $('p-remediation').innerHTML=`<div class="note"><span class="badge b-warn">ADVISORY ONLY</span> Not executable. Secret/masked lines are never emitted; unverified vendors get guidance, not push lines. To execute, build a Push Plan (Configuration → Push Plans) from remediation plans; RunForge runs it after approval.</div>
 <div class="panel"><h2>Generate plan</h2>
 <label>Device</label><select id="rpDev">${devices.devices.map(d=>`<option value="${d.id}">${esc(d.name)}</option>`).join('')}</select>
 <label><input type="checkbox" id="rpDrift" checked style="width:auto"> Include drift</label><br>
 <button class="btn" onclick="generatePlan()">Generate advisory plan</button> <span id="rpMsg" class="muted"></span>
 <div id="rpOut"></div></div>
 <div class="panel"><h2>Plans</h2><table><tr><th>Device</th><th>Version</th><th>Hash</th><th>Items</th><th>Created</th><th></th></tr>
 ${plans.plans.map(p=>`<tr><td><b>${esc(p.device_name)}</b></td><td>v${p.version}</td><td><code>${esc(p.hash.slice(0,16))}…</code></td>
 <td>${(p.items||[]).length}</td><td>${new Date(p.created*1000).toLocaleString()} by ${esc(p.created_by)}</td>
 <td><button class="btn2" onclick="viewPlan(${p.id})">View</button> <button class="btn2" onclick="exportPlan(${p.id})">Export</button></td></tr>`).join('')||'<tr><td colspan=6 class="muted">No plans yet.</td></tr>'}</table>
 <div id="planOut"></div></div>`},
async pushplans(){$('subtitle').textContent='Approval workspace — approval ≠ execution ≠ verified. ForgeCTM never pushes directly; RunForge executes.';
 const j=await api('/api/push-plans');const plans=j.plans||[];
 $('p-pushplans').innerHTML=`<div class="note"><b>approval ≠ execution ≠ verified.</b> Approving a plan does not run it; submitting to RunForge does not prove the device took it — only the post-check verifies. Capability labels stay honest: <span class="badge b-sim">simulated_fixture_tested</span> is not device-verified.</div>
 <div class="panel"><h2>Push Plans</h2><table><tr><th>Name</th><th>State</th><th>Source</th><th>Targets</th><th>Waves</th><th>Created by</th><th>Approved by</th><th>Expires</th></tr>
 ${plans.map(p=>`<tr><td><a href="#" onclick="pushPlanDetail(${Number(p.id)});return false"><b>${esc(p.name)}</b></a><br><span class="muted">#${esc(p.id)}${p.kind?' · '+esc(p.kind):''}</span></td>
 <td><span class="badge ${planBadge(p.state)}">${esc(p.state)}</span></td><td>${esc(p.source_type)}</td><td>${esc(targetCount(p))}</td><td>${esc(waveCount(p))}</td>
 <td>${esc(p.created_by||'—')}</td><td>${esc(p.approved_by||'—')}</td><td>${fmtTime(p.expires_at)}</td></tr>`).join('')||'<tr><td colspan=8 class="muted">No push plans yet — create one below.</td></tr>'}</table>
 <div id="ppDetail"></div></div>
 <div class="panel"><h2>Create push plan</h2><div class="grid2"><div>
 <label>Name</label><input id="ppName">
 <label>Source type</label><select id="ppSource"><option value="render">render</option><option value="remediation">remediation</option></select>
 <label>Targets — one per line: device_id,render_id (or a JSON array of {"device_id":…,"render_id":…})</label>
 <textarea id="ppTargets" rows="4" placeholder="1, 10&#10;2, 11"></textarea>
 <label>Remediation plan IDs (comma-separated, for source=remediation)</label><input id="ppRemed" placeholder="3, 4"></div><div>
 <label>Wave size (blank = server default)</label><input id="ppWave" type="number" min="1">
 <label>Abort threshold — count (blank = server default)</label><input id="ppAbortCount" type="number" min="0">
 <label>Abort threshold — percent (blank = server default)</label><input id="ppAbortPct" type="number" min="0" max="100">
 <label>Artifact TTL secs (blank = server default)</label><input id="ppTtl" type="number" min="0">
 <label><input type="checkbox" id="ppAutoRb" style="width:auto"> Auto-rollback on failure</label></div></div>
 <button class="btn" onclick="createPushPlan()">Create plan</button> <span id="ppMsg" class="muted"></span>
 <p class="muted">Creating a plan approves nothing and executes nothing — simulate, request approval, approve, then submit to RunForge.</p></div>`},
async executions(){$('subtitle').textContent='RunForge execution history — an execution record is not a verified device state; check the plan post-check.';
 $('p-executions').innerHTML=`<div class="note"><b>approval ≠ execution ≠ verified.</b> This is what RunForge ran; whether each device actually took the config is the push plan's post-check state.</div>
 <div class="panel"><h2>Executions</h2><div class="grid2"><div>
 <label>Plan ID</label><input id="exPlan" type="number">
 <label>Device ID</label><input id="exDevice" type="number"></div><div>
 <label>Status</label><input id="exStatus" placeholder="e.g. running / completed / failed">
 <label>Actor</label><input id="exActor"></div></div>
 <div class="actions"><button class="btn" onclick="loadExecutions()">Search</button>
 <button class="btn2" onclick="clearExecFilters()">Clear filters</button></div>
 <div id="exOut">loading…</div></div>`;
 await loadExecutions()},
async ztp(){$('subtitle').textContent='Day-0 ZTP — default-off, owner-confirm first claim, single-use serial-bound token, enroll-then-rotate. Serial/MAC is enrollment-by-claim, not cryptographic identity.';
 const [st,enr,att,tpls,devs]=await Promise.all([api('/api/ztp/status'),api('/api/ztp/enrollments'),api('/api/ztp/attempts?limit=50'),api('/api/templates'),api('/api/devices')]);
 const z=st.ztp||{};
 $('p-ztp').innerHTML=`
 ${z.enabled?'':'<div class="note"><span class="badge b-unk">ENDPOINT OFF (default)</span> Device claims are refused until an admin enables ZTP in Settings &amp; Auth (or FORGECTM_ZTP_ENABLED=1).</div>'}
 <div class="note banner-bad"><b>Transport:</b> HTTPS ${esc((z.transport||{}).https||'')}<br><b>Plain HTTP bootstrap is NOT secure</b> — ${z.http_ack_isolated_network?'isolated provisioning network acknowledged by operator.':'HTTP claims are refused until HTTPS is configured or the isolated-network acknowledgement is set in Settings.'} DHCP is out of scope (see docs/ZTP.md).</div>
 <div class="cards"><div class="card"><div class="n">${st.pending_claims}</div><div class="l">Claims pending owner confirm</div></div>
 <div class="card"><div class="n">${st.enrolled}</div><div class="l">Enrolled</div></div>
 <div class="card"><div class="n">${st.alerts_24h}</div><div class="l">Alerts (24h)</div></div>
 <div class="card"><div class="n">${z.token_ttl_secs}s</div><div class="l">Token TTL (single-use, serial-bound)</div></div></div>
 <div class="panel"><h2>Enrollments</h2>
 <table><tr><th>Serial</th><th>MAC</th><th>Device</th><th>State</th><th>Allowlisted</th><th>Config hash</th><th>Rotation</th><th>Actions</th></tr>
 ${enr.enrollments.map(e=>`<tr><td><code>${esc(e.serial)}</code></td><td>${esc(e.mac||'—')}</td>
 <td>${esc(e.device_name||(e.device_id?'#'+e.device_id:'—'))}<br><span class="muted">${esc(e.site)} ${esc(e.role)}</span></td>
 <td><span class="badge ${ztpBadge(e.state)}">${esc(e.state)}</span></td><td>${e.allowlisted?'yes':'<span class="badge b-warn">NO</span>'}</td>
 <td><code>${e.config_hash?esc(e.config_hash.slice(0,12))+'…':'—'}</code></td><td>${esc(e.rotation_state||'—')}</td>
 <td><div class="actions">
 ${e.state==='claimed_pending_confirm'?`<button class="btn" onclick="ztpConfirm(${e.id})">Confirm</button><button class="btn2" onclick="ztpReject(${e.id})">Reject</button>`:''}
 ${['confirmed','token_issued'].includes(e.state)?`<button class="btn2" onclick="ztpIssue(${e.id},false)">Issue token</button>`:''}
 ${['config_delivered','enrolled'].includes(e.state)?`<button class="btn2" onclick="ztpIssue(${e.id},true)">Re-confirm + new token</button>`:''}
 ${!['revoked','rejected'].includes(e.state)?`<button class="btn2" onclick="ztpRevoke(${e.id})">Revoke</button>`:''}
 <button class="btn2" onclick="ztpDetail(${e.id})">Detail</button></div></td></tr>`).join('')||'<tr><td colspan=8 class="muted">No enrollments — pre-register an expected device below.</td></tr>'}</table>
 <div id="ztpOut"></div></div>
 <div class="panel"><h2>Pre-register expected device (serial allowlist)</h2>
 <div class="grid2"><div>
 <label>Serial (required)</label><input id="zeSerial" placeholder="EOS-8841-2210">
 <label>MAC (optional)</label><input id="zeMac" placeholder="aa:bb:cc:dd:ee:ff">
 <label>Device name</label><input id="zeName" placeholder="spine-07">
 <label>Site / Role</label><input id="zeSite" placeholder="London"><input id="zeRole" placeholder="spine"></div><div>
 <label>Vendor / OS family</label><input id="zeVendor" placeholder="Arista"><input id="zeOs" placeholder="EOS">
 <label>Bootstrap template</label><select id="zeTpl"><option value="">— choose at confirm —</option>${tpls.templates.map(t=>`<option value="${t.id}">${esc(t.name)} (${esc(t.vendor)} ${esc(t.os_family)})</option>`).join('')}</select>
 <label>Existing device (optional)</label><select id="zeDev"><option value="">— create from name at confirm —</option>${devs.devices.map(d=>`<option value="${d.id}">${esc(d.name)}</option>`).join('')}</select>
 <label>Bootstrap cred ref (reference only, never plaintext)</label><input id="zeCred" placeholder="vault://ztp/bootstrap or env:NAME"></div></div>
 <button class="btn" onclick="ztpCreate()">Pre-register</button> <span id="zeMsg" class="muted"></span>
 <p class="muted">Pre-registration does not skip owner confirmation: the first claim still waits for Confirm above. Collection stays OFF after enrollment until you enable it per device.</p></div>
 <div class="panel"><h2>Claim attempts &amp; alerts</h2>
 <table><tr><th>When</th><th>Serial</th><th>Action</th><th>Result</th><th>Source IP</th><th>Detail</th></tr>
 ${att.attempts.map(x=>`<tr><td>${fmtTime(x.created)}</td><td><code>${esc(x.serial)}</code></td><td>${esc(x.action)}</td>
 <td>${x.alert?'<span class="badge b-bad">ALERT</span> ':''}${esc(x.result)}</td><td>${esc(x.source_ip)}</td><td class="muted">${esc(x.detail)}</td></tr>`).join('')||'<tr><td colspan=6 class="muted">No attempts yet.</td></tr>'}</table></div>`}

};


const compBadge=s=>({PASS:'b-ok',FAIL:'b-bad',UNKNOWN:'b-unk',STALE:'b-warn',UNSUPPORTED:'b-bad',WAIVED:'b-warn'}[s]||'b-unk');
async function evaluateAll(){$('evalMsg').textContent='evaluating…';try{await api('/api/compliance/evaluate','POST',{});go('compliance')}catch(e){$('evalMsg').textContent=e.error||'failed'}}
async function evaluateDevice(id){try{await api('/api/compliance/evaluate','POST',{device_id:id});deviceDetail(id);strip()}catch(e){alert(e.error||JSON.stringify(e))}}
async function toggleRule(id,on){try{await api('/api/compliance/rules/'+id,'PUT',{enabled:on});go('compliance')}catch(e){alert(e.error||JSON.stringify(e))}}
async function createRule(){try{await api('/api/compliance/rules','POST',{name:$('crName').value,rule_type:$('crType').value,severity:$('crSev').value,pattern:$('crPattern').value,section:$('crSection').value,value_key:$('crKey').value,expected_value:$('crVal').value,selector:JSON.parse($('crSel').value||'{}'),presence_only:$('crPresence').checked});go('compliance')}catch(e){$('crMsg').textContent=(e.error||'')+' '+JSON.stringify(e.issues||'')}}
async function createWaiver(){try{await api('/api/compliance/waivers','POST',{rule_id:+$('wRule').value,device_id:+$('wDev').value,reason:$('wReason').value,expires_in_secs:+$('wDays').value*86400});go('compliance')}catch(e){$('wMsg').textContent=e.error||'failed'}}
async function revokeWaiver(id){try{await api('/api/compliance/waivers/'+id,'DELETE');go('compliance')}catch(e){alert(e.error||JSON.stringify(e))}}
async function generatePlan(){try{const p=await api('/api/remediation-plans','POST',{device_id:+$('rpDev').value,include_drift:$('rpDrift').checked});
 $('rpOut').innerHTML=`<div class="note"><span class="badge b-warn">ADVISORY ONLY</span> plan v${p.version} hash <code>${esc(p.hash.slice(0,16))}…</code> executable: <b>false</b><pre>${esc(p.diff_text)}</pre></div>`;strip()}
 catch(e){$('rpMsg').textContent=e.error||'failed'}}
async function viewPlan(id){try{const p=await api('/api/remediation-plans/'+id);
 $('planOut').innerHTML=`<h3>${esc(p.device_name)} v${p.version} — advisory, not executable</h3>
 <p class="muted">Pinned inputs: <code>${esc(JSON.stringify(p.inputs))}</code></p><pre>${esc(p.diff_text)}</pre>`}
 catch(e){alert(e.error||JSON.stringify(e))}}
async function exportPlan(id){try{const r=await fetch('/api/remediation-plans/'+id+'/export',{headers:{'Authorization':'Bearer '+token}});
 const t=await r.text();$('planOut').innerHTML=`<h3>Redacted export</h3><pre>${esc(t)}</pre>`}catch(e){alert('export failed')}}

const stateBadge=s=>({PASS:'b-ok',DRIFT:'b-warn',UNKNOWN:'b-unk',STALE:'b-warn',UNSUPPORTED:'b-bad'}[s]||'b-unk');
async function deviceDetail(id){try{const d=await api('/api/devices/'+id);const c=d.collection;
 const bk=await api('/api/backups?device_id='+id);
 $('devDetail').innerHTML=`<div class="note"><h2>${esc(d.name)} — ${esc(d.vendor)} ${esc(d.os_family)} · ${esc(d.site)} · role ${esc(d.role)}</h2>
 <p>Collection: <b>${c.enabled?'ENABLED':'OFF (default)'}</b> · command <code>${esc(c.command||'UNSUPPORTED vendor')}</code> · parser <span class="badge b-sim">${esc(c.parser_label)}</span><br>
 Last: ${esc(c.last_status)} ${c.last_at?new Date(c.last_at*1000).toLocaleString():''} ${c.last_error?'<br><span class="badge b-bad">'+esc(c.last_error)+'</span>':''}<br>
 Latest backup: ${d.latest_backup?('v'+d.latest_backup.version+' · '+new Date(d.latest_backup.created*1000).toLocaleString()):'none'} ·
 Drift: ${d.latest_drift?('<span class="badge '+stateBadge(d.latest_drift.state)+'">'+esc(d.latest_drift.state)+'</span> '+esc(d.latest_drift.reason)):'<span class="badge b-unk">UNKNOWN</span> not computed'}</p>
 <div class="grid2"><div>
 <label><input type="checkbox" id="cEnabled" ${c.enabled?'checked':''} style="width:auto"> Collection enabled</label>
 <label>SSH host (blank = mgmt IP)</label><input id="cHost" value="${esc(d.ssh_host||'')}">
 <label>SSH port</label><input id="cPort" type="number" value="${d.ssh_port}">
 <label>SSH username (read-only account)</label><input id="cUser" value="${esc(d.ssh_username||'')}">
 <label>Credential ref — env:NAME / file:/path / keyfile:/path (never plaintext)</label><input id="cCred" value="${esc(d.credential_ref||'')}" placeholder="env:DEVICE_PW"></div><div>
 <label>Host-key policy</label><select id="cPolicy"><option ${d.host_key_policy==='tofu'?'selected':''}>tofu</option><option ${d.host_key_policy==='pinned'?'selected':''}>pinned</option></select>
 <label>Host-key fingerprint (SHA256:…)</label><input id="cFp" value="${esc(d.host_key_fingerprint||'')}">
 <label>Interval secs (0=manual, ≥10 scheduled)</label><input id="cInterval" type="number" value="${d.collection_interval_secs}">
 <label>Timeout secs</label><input id="cTimeout" type="number" value="${d.collection_timeout_secs}"></div></div>
 <button class="btn" onclick="saveCollection(${d.id})">Save collection config</button>
 <button class="btn2" onclick="collectNow(${d.id})">Collect now</button>
 <button class="btn2" onclick="computeDrift(${d.id},true)">Compute drift</button>
 <span id="cMsg" class="muted"></span><div id="cOut"></div>
 <h3>Compliance (latest per rule)</h3>
 ${d.compliance&&d.compliance.results.length?`<table><tr><th>Rule</th><th>Severity</th><th>State</th><th>Reason</th></tr>
 ${d.compliance.results.map(r=>`<tr><td>${esc(r.rule_name)}</td><td>${esc(r.severity)}</td><td><span class="badge ${compBadge(r.effective_state)}">${esc(r.effective_state)}</span></td><td class="muted">${esc(r.reason)}</td></tr>`).join('')}</table>`
 :'<p class="muted">Not evaluated yet — UNKNOWN, never compliant. <button class="btn2" onclick="evaluateDevice('+d.id+')">Evaluate now</button></p>'}
 <h3>ZTP enrollment</h3>
 ${d.ztp_enrollment?`<p>Serial <code>${esc(d.ztp_enrollment.serial)}</code> · <span class="badge ${ztpBadge(d.ztp_enrollment.state)}">${esc(d.ztp_enrollment.state)}</span> ${d.ztp_enrollment.rotation_state?'· rotation: <b>'+esc(d.ztp_enrollment.rotation_state)+'</b>':''} <a href="#" onclick="go('ztp');return false">open Day-0 ZTP</a></p>`:'<p class="muted">No ZTP enrollment for this device. <a href="#" onclick="go(\'ztp\');return false">Pre-register in Day-0 ZTP</a></p>'}
 <h3>Backup history</h3><table><tr><th>Version</th><th>Collected</th><th>By</th><th>Hash</th></tr>
 ${bk.backups.map(b=>`<tr><td>v${b.version}</td><td>${new Date(b.created*1000).toLocaleString()}</td><td>${esc(b.collected_by)}</td><td><code>${esc(b.blob_hash.slice(0,16))}…</code></td></tr>`).join('')||'<tr><td colspan=4 class="muted">No backups.</td></tr>'}</table></div>`;
 $('devDetail').scrollIntoView({behavior:'smooth'})}catch(e){alert(e.error||JSON.stringify(e))}}
async function saveCollection(id){try{await api('/api/devices/'+id+'/collection','PUT',{
 enabled:$('cEnabled').checked,ssh_host:$('cHost').value,ssh_port:+$('cPort').value,
 ssh_username:$('cUser').value,credential_ref:$('cCred').value,host_key_policy:$('cPolicy').value,
 host_key_fingerprint:$('cFp').value,interval_secs:+$('cInterval').value,timeout_secs:+$('cTimeout').value});
 $('cMsg').textContent='saved ✓';strip()}catch(e){$('cMsg').textContent=e.error||JSON.stringify(e)}}
async function collectNow(id){$('cMsg').textContent='collecting (read-only SSH)…';
 try{const j=await api('/api/devices/'+id+'/collect','POST',{});
 $('cOut').innerHTML=`<div class="note"><span class="badge b-ok">COLLECTED</span> backup v${j.version}${j.unchanged?' (unchanged, no new version)':''} · masked regions ${j.masked_regions} · host key ${esc(j.host_key_fingerprint)}${j.host_key_newly_pinned?' (newly pinned, TOFU)':''}</div>`;strip()}
 catch(e){$('cOut').innerHTML=`<div class="note"><span class="badge b-bad">${esc(e.kind||'FAILED')}</span> ${esc(e.error||'')} — previous backup untouched.</div>`}}
async function computeDrift(id,inline){try{const j=await api('/api/drift','POST',{device_id:id});
 const html=`<div class="note"><span class="badge ${stateBadge(j.state)}">${esc(j.state)}</span> ${esc(j.reason)}
 <br>added ${j.added} · removed ${j.removed} · masked ${j.masked_regions} · parser ${esc(j.parser_label)}
 <pre>${esc(JSON.stringify(j.detail,null,2))}</pre></div>`;
 if(inline&&$('cOut'))$('cOut').innerHTML=html; else if($('driftOut'))$('driftOut').innerHTML=html; strip()}
 catch(e){alert(e.error||JSON.stringify(e))}}
async function viewBackup(id){try{const j=await api('/api/backups/'+id);
 $('backupOut').innerHTML=`<h3>${esc(j.backup.device_name)} v${j.backup.version} — redacted normalized (masked ${j.masked_regions})</h3><pre>${esc(j.redacted_normalized_text)}</pre>`}
 catch(e){$('backupOut').innerHTML=`<div class="note"><span class="badge b-bad">${e.status||''}</span> ${esc(e.error||'')}</div>`}}
async function diffBackup(id){try{const j=await api('/api/backups/'+id+'/diff');
 $('backupOut').innerHTML=`<h3>Diff v${j.from_version} → v${j.to_version} (+${j.diff.added} / −${j.diff.removed}, non-diffable ${j.diff.non_diffable_lines})</h3><pre>${esc(JSON.stringify(j.diff.sections,null,2))}</pre>`}
 catch(e){$('backupOut').innerHTML=`<div class="note"><span class="badge b-bad">${e.status||''}</span> ${esc(e.error||'')}</div>`}}
async function verifyBackup(id){try{const j=await api('/api/backups/'+id+'/verify-restore','POST',{});
 $('backupOut').innerHTML=`<div class="note">Exists: yes · Restore-ready: <span class="badge ${j.restore_ready?'b-ok':'b-bad'}">${j.restore_ready?'YES':'NO'}</span> ${esc(j.detail)}</div>`}
 catch(e){alert(e.error||JSON.stringify(e))}}
async function doSearch(){try{const j=await api('/api/search?q='+encodeURIComponent($('q').value));
 $('searchOut').innerHTML=j.results.length?`<table><tr><th>Device</th><th>Backup</th><th>Snippet (redacted)</th></tr>
 ${j.results.map(r=>`<tr><td><b>${esc(r.device_name)}</b></td><td>#${r.backup_id}</td><td><code>${esc(r.snippet)}</code></td></tr>`).join('')}</table>`
 :'<p class="muted">No matches in redacted index.</p>'}catch(e){alert(e.error||JSON.stringify(e))}}
async function saveSettings(){try{await api('/api/settings','PUT',{staleness_ttl_secs:+$('sTtl').value,retention_keep_n:+$('sKeepN').value,retention_keep_days:+$('sKeepDays').value});
 $('sMsg').textContent='saved ✓'}catch(e){$('sMsg').textContent=e.error||'failed (admin only)'}}

async function createPushPlan(){const msg=$('ppMsg');
 const num=id=>{const v=$(id).value.trim();return v===''?undefined:Number(v)};
 try{const name=$('ppName').value.trim();if(!name)throw{error:'name is required'};
  const source=$('ppSource').value;const raw=$('ppTargets').value.trim();let targets=[];
  if(raw){if(raw.startsWith('['))targets=JSON.parse(raw).map(t=>({device_id:+t.device_id,render_id:+t.render_id}));
   else targets=raw.split(/\n+/).map(l=>l.trim()).filter(Boolean).map(l=>{const a=l.split(/[,\s:]+/).filter(Boolean);return{device_id:+a[0],render_id:+a[1]}});
   if(targets.some(t=>!(t.device_id>0)||!(t.render_id>0)))throw{error:'each target needs a numeric device_id and render_id'}}
  const remed=$('ppRemed').value.split(/[,\s]+/).filter(Boolean).map(Number);
  if(remed.some(n=>!(n>0)))throw{error:'remediation plan IDs must be numeric'};
  if(source==='render'&&!targets.length)throw{error:'source=render needs at least one target (device_id,render_id)'};
  if(source==='remediation'&&!remed.length)throw{error:'source=remediation needs at least one remediation plan ID'};
  const body={name,source_type:source,targets,remediation_plan_ids:remed,auto_rollback:$('ppAutoRb').checked};
  const wave=num('ppWave'),ac=num('ppAbortCount'),ap=num('ppAbortPct'),ttl=num('ppTtl');
  if(wave!==undefined)body.wave_size=wave;if(ac!==undefined)body.abort_threshold_count=ac;
  if(ap!==undefined)body.abort_threshold_percent=ap;if(ttl!==undefined)body.artifact_ttl_secs=ttl;
  msg.textContent='creating…';const p=await api('/api/push-plans','POST',body);strip();
  await go('pushplans');if(p&&p.id)pushPlanDetail(p.id)}
 catch(e){msg.textContent=e.error||JSON.stringify(e)}}
async function openPushPlan(id){await go('pushplans');pushPlanDetail(id)}
async function pushPlanDetail(id){try{const p=await api('/api/push-plans/'+id);renderPushPlan(p);
 const el=$('ppDetail');if(el)el.scrollIntoView({behavior:'smooth'})}
 catch(e){alert(e.error||JSON.stringify(e))}}
function renderPushPlan(p){const targets=p.targets||[],events=p.events||[],rf=p.runforge||{};
 const st=String(p.state||'').toLowerCase();
 const simCap=!!p.simulated_capability_ack_required||targets.some(t=>/simulat|fixture/i.test(String(t.capability_label||'')));
 const byAction={simulate:['draft','created','simulated'],request:['draft','created','simulated'],
  approve:['pending_approval','awaiting_approval','approval_requested','pending'],
  reject:['pending_approval','awaiting_approval','approval_requested','pending'],
  submit:['approved'],poll:['submitted','running','executing','in_progress','partially_failed','partial'],
  rollback:['completed','succeeded','success','verified','failed','partially_failed','partial'],
  cancel:['draft','created','simulated','pending_approval','awaiting_approval','approval_requested','pending','approved']};
 const known=[...new Set(Object.values(byAction).flat())];
 const show=a=>!known.includes(st)||byAction[a].includes(st);
 const sim=p.simulation;
 const simText=sim===null||sim===undefined||sim===''?'':typeof sim==='string'?sim:
  (typeof sim.diff==='string'?sim.diff:typeof sim.diff_text==='string'?sim.diff_text:
  typeof sim.text==='string'?sim.text:JSON.stringify(sim,null,2));
 $('ppDetail').innerHTML=`<div class="note"><h2>${esc(p.name)} <span class="badge ${planBadge(p.state)}">${esc(p.state)}</span></h2>
 <p class="muted">#${esc(p.id)} · source ${esc(p.source_type)}${p.kind?' · kind '+esc(p.kind):''} · plan hash <code>${shortHash(p.plan_hash)}</code><br>
 Created by ${esc(p.created_by||'—')} ${fmtTime(p.created)} · approved by ${esc(p.approved_by||'—')}${p.approval_id?' (approval #'+esc(p.approval_id)+')':''} · expires ${fmtTime(p.expires_at)} · updated ${fmtTime(p.updated)}</p>
 <div class="note"><b>approval ≠ execution ≠ verified.</b> Approval authorizes; RunForge execution runs it; only each target's post-check verifies the device state.</div>
 ${simCap?'<div class="note banner-sim"><span class="badge b-sim">SIMULATED CAPABILITY</span> One or more targets are <b>simulated_fixture_tested</b> — fixture-tested, <b>not device-verified</b>. Approving requires acknowledging this below.</div>':''}
 ${rf.configured===false?'<div class="note banner-bad"><span class="badge b-bad">RUNFORGE NOT CONFIGURED</span> This plan can be simulated and approved, but it cannot be submitted until RunForge is configured in Settings &amp; Auth.</div>':
   rf.configured===true?'<p class="muted">RunForge: <span class="badge b-ok">CONFIGURED</span>'+(rf.state?' · '+esc(rf.state):'')+'</p>':''}
 ${!known.includes(st)?'<p class="muted">Unrecognized plan state — showing all actions; the server rejects invalid transitions.</p>':''}
 <div class="actions">
 ${show('simulate')?`<button class="btn2" onclick="planAction(${Number(p.id)},'simulate')">Simulate</button>`:''}
 ${show('request')?`<button class="btn2" onclick="planAction(${Number(p.id)},'request-approval')">Request approval</button>`:''}
 ${show('approve')?`<button class="btn" onclick="planAction(${Number(p.id)},'approve')">Approve</button>`:''}
 ${show('reject')?`<button class="btn2" onclick="planAction(${Number(p.id)},'reject')">Reject</button>`:''}
 ${show('submit')?`<button class="btn" onclick="planAction(${Number(p.id)},'submit')">Submit to RunForge</button>`:''}
 ${show('poll')?`<button class="btn2" onclick="planAction(${Number(p.id)},'poll')">Poll RunForge</button>`:''}
 ${show('rollback')?`<button class="btn2" onclick="planAction(${Number(p.id)},'rollback')">Rollback</button>`:''}
 ${show('cancel')?`<button class="btn2" onclick="planAction(${Number(p.id)},'cancel')">Cancel plan</button>`:''}
 <button class="btn2" onclick="pushPlanDetail(${Number(p.id)})">Refresh</button>
 <span id="ppActionMsg" class="muted"></span></div>
 ${show('approve')?`<label><input type="checkbox" id="ppAckSim" style="width:auto"> I acknowledge the simulated capability (simulated_fixture_tested ≠ device-verified) for this plan</label><br>`:''}
 ${show('rollback')?`<label><input type="checkbox" id="ppAckRb" style="width:auto"> I acknowledge rollback transfers secret material to RunForge for the restore</label><br>`:''}
 ${simText?`<h3>Simulation diff</h3><pre>${esc(simText)}</pre>`:''}
 ${witnessPanel(p)}
 <h3>Targets</h3><table><tr><th>Device</th><th>Wave</th><th>State</th><th>Artifact hash</th><th>Pre-push backup</th><th>Rollback</th><th>Capability</th><th>RunForge exec</th><th>Post-check</th><th>Error</th></tr>
 ${targets.map(t=>{const man=t.manifest_summary??t.manifest;return `<tr><td><b>${esc(t.device_name||('#'+t.device_id))}</b><br><span class="muted">#${esc(t.device_id)}</span></td>
 <td>${esc(t.wave??'—')}</td><td><span class="badge ${planBadge(t.state)}">${esc(t.state||'—')}</span></td>
 <td><code>${shortHash(t.artifact_hash)}</code>${man?'<br><span class="muted">'+esc(detailText(man).slice(0,160))+'</span>':''}</td>
 <td><code>${shortHash(t.pre_push_backup_hash)}</code></td>
 <td>${esc(t.rollback_method||'—')}<br>${t.rollback_supported?'<span class="badge b-ok">supported</span>':'<span class="badge b-bad">NOT supported</span>'}</td>
 <td><span class="badge ${capBadge(t.capability_label)}">${esc(t.capability_label||'unknown')}</span></td>
 <td>${esc(t.runforge_execution_id??'—')}</td>
 <td>${t.post_check_state?`<span class="badge ${planBadge(t.post_check_state)}">${esc(t.post_check_state)}</span>`:'<span class="badge b-unk">not verified</span>'}</td>
 <td class="muted">${esc(t.error||'')}</td></tr>`}).join('')||'<tr><td colspan=10 class="muted">No targets on this plan.</td></tr>'}</table>
 <h3>Lifecycle timeline</h3><table><tr><th>When</th><th>Event</th><th>Actor</th><th>Detail</th></tr>
 ${events.map(e=>`<tr><td>${fmtTime(e.created)}</td><td><b>${esc(e.event)}</b></td><td>${esc(e.actor||'—')}</td><td class="muted">${esc(detailText(e.detail))}</td></tr>`).join('')||'<tr><td colspan=4 class="muted">No events yet.</td></tr>'}</table></div>`}
async function planAction(id,action){let body={};
 if(action==='approve')body={acknowledge_simulated_capability:!!($('ppAckSim')&&$('ppAckSim').checked)};
 if(action==='rollback'){if(!confirm('Request rollback of this plan via RunForge?'))return;
  body={acknowledge_rollback_secret_transfer:!!($('ppAckRb')&&$('ppAckRb').checked)}}
 if(action==='reject'&&!confirm('Reject this push plan?'))return;
 if(action==='cancel'&&!confirm('Cancel this push plan?'))return;
 if(action==='submit'&&!confirm('Submit this approved plan to RunForge for execution?'))return;
 const msg=$('ppActionMsg');if(msg)msg.textContent=action+'…';
 try{await api('/api/push-plans/'+id+'/'+action,'POST',body);strip();
  await go('pushplans');pushPlanDetail(id)}
 catch(e){if(msg)msg.innerHTML='<span class="badge b-bad">ERROR '+(e.status||'')+'</span> '+esc(e.error||JSON.stringify(e))}}
function witnessPanel(p){const w=p.witness||{};const cfg=w.config||{};
 const stage=(label,x)=>x?`<tr><td>${label}</td><td>${x.verdict?`<span class="badge ${x.verdict==='PASS'?'b-ok':x.verdict==='PASS_WITH_WARNINGS'?'b-warn':'b-bad'}">${esc(x.verdict)}</span>`:'<span class="badge b-unk">not run</span>'}</td>
 <td>${esc(x.run_id||'—')}${x.checked_at?'<br><span class="muted">'+fmtTime(x.checked_at)+(x.fresh===false?' · STALE':'')+'</span>':''}</td>
 <td>${x.evidence_ref&&x.evidence_ref.evidence_url?`<a href="${esc(x.evidence_ref.evidence_url)}" target="_blank" rel="noopener">evidence (reference)</a>`:'—'}</td>
 <td>${x.warning_ack&&x.warning_ack.actor?'ack by '+esc(x.warning_ack.actor):(x.verdict==='PASS_WITH_WARNINGS'?'<span class="badge b-warn">ack required</span>':'—')}</td></tr>`:'';
 return `<div class="note"><h3>ForgeWitness gate <span class="badge ${w.attached?'b-info':'b-unk'}">${esc(w.gate_label||'built-in-gates-only')}</span></h3>
 ${w.attached?`<p class="muted">Pack <code>${esc(w.pack_id)}</code> v${esc(w.pack_version)} hash <code>${shortHash(w.pack_hash)}</code> · intent hash <code>${shortHash(w.intent_hash)}</code> · freshness ${esc(w.freshness_ttl_secs)}s · contract ${esc(w.contract||'forgecheck/1')}<br>
 Pre-check gates submit, post-check gates complete. UNKNOWN/adapter-down blocks; PASS_WITH_WARNINGS needs audited ack (approver/admin). Evidence by reference only — raw evidence stays in ForgeWitness.</p>
 <table><tr><th>Stage</th><th>Verdict</th><th>Run</th><th>Evidence</th><th>Warning ack</th></tr>${stage('pre',w.pre)}${stage('post',w.post)}</table>`
 :`<p class="muted">${esc(w.note||'No pack attached: built-in gates only.')} Adapter ${cfg.configured?'<span class="badge b-ok">CONFIGURED</span>':'<span class="badge b-warn">NOT CONFIGURED</span> (Settings &amp; Auth)'}</p>`}
 <div class="grid2"><div>
 <label>Pack ID</label><input id="witPack" value="${esc(w.pack_id||'')}" placeholder="pack-…">
 <label>Intent snapshot JSON</label><textarea id="witIntent" rows="2">${esc(JSON.stringify(w.intent_snapshot||{}))}</textarea></div><div>
 <label>Ack / detach reason</label><input id="witReason" placeholder="required for ack and detach">
 <label><input type="checkbox" id="witDetachAck" style="width:auto"> I acknowledge built-in-gates-only after detach (re-approval required if approved)</label></div></div>
 <div class="actions">
 <button class="btn2" onclick="witnessAction(${Number(p.id)},'attach')">Attach pack</button>
 <button class="btn2" onclick="witnessAction(${Number(p.id)},'pre-check')">Run pre-check</button>
 <button class="btn2" onclick="witnessAction(${Number(p.id)},'post-check')">Run post-check</button>
 <button class="btn2" onclick="witnessAck(${Number(p.id)},'pre')">Ack pre warnings</button>
 <button class="btn2" onclick="witnessAck(${Number(p.id)},'post')">Ack post warnings</button>
 <button class="btn2" onclick="witnessAction(${Number(p.id)},'detach')">Detach (escape)</button>
 <span id="witMsg" class="muted"></span></div></div>`}
async function witnessAction(id,action){const msg=$('witMsg');let body={};
 try{
  if(action==='attach')body={pack_id:$('witPack').value.trim(),intent:JSON.parse($('witIntent').value||'{}')};
  if(action==='detach'){if(!confirm('Detach ForgeWitness pack? Built-in gates only; approved plans need re-approval.'))return;
   body={reason:$('witReason').value,acknowledge_built_in_gates_only:$('witDetachAck').checked}}
  if(msg)msg.textContent=action+'…';
  await api('/api/push-plans/'+id+'/witness/'+action,'POST',body);strip();
  await go('pushplans');pushPlanDetail(id)}
 catch(e){if(msg)msg.innerHTML='<span class="badge b-bad">ERROR '+(e.status||'')+'</span> '+esc(e.error||JSON.stringify(e))}}
async function witnessAck(id,stage){const msg=$('witMsg');
 try{await api('/api/push-plans/'+id+'/witness/ack','POST',{stage,ack_reason:$('witReason').value});strip();
  await go('pushplans');pushPlanDetail(id)}
 catch(e){if(msg)msg.innerHTML='<span class="badge b-bad">ERROR '+(e.status||'')+'</span> '+esc(e.error||JSON.stringify(e))}}
async function saveWitness(){try{await api('/api/settings','PUT',{forgewitness_base_url:$('fwBase').value.trim(),
  forgewitness_token_ref:$('fwTokenRef').value.trim(),forgewitness_timeout_secs:Number($('fwTimeout').value)});
  $('fwMsg').textContent='saved ✓';strip()}
 catch(e){$('fwMsg').textContent=e.error||'failed (admin only)'}}
async function loadExecutions(){const q=new URLSearchParams();
 [['plan_id','exPlan'],['device_id','exDevice'],['status','exStatus'],['actor','exActor']].forEach(([k,id])=>{
  const v=$(id)&&$(id).value.trim();if(v)q.set(k,v)});
 try{const j=await api('/api/executions'+(q.toString()?'?'+q.toString():''));
  const rows=j.executions||[];
  $('exOut').innerHTML=`<table><tr><th>ID</th><th>Plan</th><th>Device</th><th>Wave</th><th>RunForge exec</th><th>State</th><th>Actor</th><th>Started</th><th>Finished</th><th>Detail</th></tr>
  ${rows.map(x=>`<tr><td>${esc(x.id)}</td>
  <td>${x.plan_id!=null?`<a href="#" onclick="openPushPlan(${Number(x.plan_id)});return false">#${esc(x.plan_id)}</a>`:'—'}</td>
  <td><b>${esc(x.device_name||'—')}</b></td><td>${esc(x.wave??'—')}</td><td>${esc(x.runforge_execution_id??'—')}</td>
  <td><span class="badge ${planBadge(x.state)}">${esc(x.state||'—')}</span></td><td>${esc(x.actor||'—')}</td>
  <td>${fmtTime(x.started)}</td><td>${fmtTime(x.finished)}</td>
  <td class="muted">${esc(detailText(x.detail))}</td></tr>`).join('')||'<tr><td colspan=10 class="muted">No executions match.</td></tr>'}</table>`}
 catch(e){$('exOut').innerHTML='<div class="note"><span class="badge b-bad">ERROR '+(e.status||'')+'</span> '+esc(e.error||JSON.stringify(e))+'</div>'}}
function clearExecFilters(){['exPlan','exDevice','exStatus','exActor'].forEach(id=>{if($(id))$(id).value=''});loadExecutions()}
async function saveRunForge(){const idVal=v=>/^\d+$/.test(v)?Number(v):v;
 const body={runforge_base_url:$('rfBase').value.trim(),runforge_project_id:idVal($('rfProject').value.trim()),
  runforge_template_id:idVal($('rfTemplate').value.trim()),runforge_token_ref:$('rfTokenRef').value.trim(),
  push_sod_required:$('pushSod').checked};
 const ttl=$('pushTtl').value.trim();if(ttl!=='')body.push_artifact_ttl_secs=Number(ttl);
 try{await api('/api/settings','PUT',body);$('rfMsg').textContent='saved ✓';strip()}
 catch(e){$('rfMsg').textContent=e.error||'failed (admin only)'}}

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

const ztpBadge=s=>({enrolled:'b-ok',confirmed:'b-info',token_issued:'b-info',config_delivered:'b-info',claimed_pending_confirm:'b-warn',expected:'b-unk',rejected:'b-bad',expired:'b-unk',revoked:'b-bad'}[s]||'b-unk');
async function ztpCreate(){try{const body={serial:$('zeSerial').value,mac:$('zeMac').value,device_name:$('zeName').value,site:$('zeSite').value,role:$('zeRole').value,vendor:$('zeVendor').value,os_family:$('zeOs').value,bootstrap_cred_ref:$('zeCred').value};
 if($('zeTpl').value)body.template_id=+$('zeTpl').value; if($('zeDev').value)body.device_id=+$('zeDev').value;
 await api('/api/ztp/enrollments','POST',body);go('ztp')}catch(e){$('zeMsg').textContent=e.error||JSON.stringify(e)}}
async function ztpConfirm(id){try{const j=await api('/api/ztp/enrollments/'+id+'/confirm','POST',{});
 alert('Confirmed. Bootstrap config hash pinned: '+(j.rendered.config_hash||'').slice(0,16)+'… Device polls claim/status for its single-use token.');go('ztp')}
 catch(e){alert('Confirm failed: '+(e.error||JSON.stringify(e))+' — assign template/device via API if missing')}}
async function ztpReject(id){const reason=prompt('Reject reason:');if(reason===null)return;
 try{await api('/api/ztp/enrollments/'+id+'/reject','POST',{reason});go('ztp')}catch(e){alert(e.error||JSON.stringify(e))}}
async function ztpRevoke(id){if(!confirm('Revoke enrollment and its tokens?'))return;
 try{await api('/api/ztp/enrollments/'+id+'/revoke','POST',{});go('ztp')}catch(e){alert(e.error||JSON.stringify(e))}}
async function ztpIssue(id,reconfirm){try{const j=await api('/api/ztp/enrollments/'+id+'/issue-token','POST',{reconfirm});
 $('ztpOut').innerHTML=`<div class="note"><b>Token shown once</b> (single-use, serial-bound, expires ${fmtTime(j.expires_at)}):<pre>${esc(j.token)}</pre>Give it to the device over a trusted channel only.</div>`;strip()}
 catch(e){alert(e.error||JSON.stringify(e))}}
async function ztpDetail(id){try{const j=await api('/api/ztp/enrollments/'+id);const e=j.enrollment;
 $('ztpOut').innerHTML=`<div class="note"><h3>${esc(e.serial)} — ${esc(e.state)}</h3>
 <p class="muted">Allowlisted: ${e.allowlisted?'yes':'NO'} · confirmed by ${esc(e.confirmed_by||'—')} · config hash <code>${esc(e.config_hash||'—')}</code> · rotation ${esc(e.rotation_state||'—')}</p>
 <h3>Bootstrap config preview (redacted)</h3><pre>${esc(e.config_preview_redacted||'(not rendered yet — confirm the claim)')}</pre>
 <h3>Attempts</h3><pre>${esc((e.attempts||[]).map(x=>new Date(x.created*1000).toISOString()+' '+x.action+' '+x.result+(x.alert?' ALERT':'')+' '+x.detail).join('\n')||'none')}</pre></div>`}
 catch(e){alert(e.error||JSON.stringify(e))}}
async function saveZtpSettings(){try{await api('/api/settings','PUT',{ztp_enabled:$('zEnabled').checked,ztp_http_ack_isolated_network:$('zHttpAck').checked,ztp_token_ttl_secs:+$('zTtl').value,ztp_rate_limit_per_ip_per_min:+$('zRateIp').value,ztp_rate_limit_global_per_min:+$('zRateG').value});
 $('zMsg').textContent='saved ✓';strip()}catch(e){$('zMsg').textContent=e.error||'failed (admin only)'}}
async function boot(){if(!token){$('login').style.display='';return}
 try{const me=await api('/api/auth/me');$('login').style.display='none';$('app').style.display='';
 $('who').textContent=me.username+' · '+me.role;buildNav();go('overview')}
 catch(e){token='';localStorage.removeItem('fctm_token');$('login').style.display=''}}
boot();
</script></body></html>"##;
