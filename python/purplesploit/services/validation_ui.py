"""Operator dashboard (S3) for the validation web service — a single self-contained
HTML page. It is the UI shell only (no secrets); the JS calls the token-protected
`/api/v1/validation/*` API (with the operator's API token only when the server runs
secure; the default is insecure / no token). Served at ``GET /`` by
``validation_api.build_validation_app`` behind a UI-friendly CSP.

Here an operator sets ALL the validation run arguments (domain, DC IP, identity,
password/hash, DNS, target, per-technique params, allow-destructive) and runs
discover / a technique / IOC readiness / the credential list against the engine.
"""
from __future__ import annotations

DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PurpleSploit — Validation</title>
<style>
  :root{--bg:#0f1117;--panel:#171a23;--line:#262b38;--fg:#e6e8ee;--dim:#8b93a7;
        --accent:#7c5cff;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
  header{padding:14px 20px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:12px}
  header h1{font-size:16px;margin:0;font-weight:600}
  header .tag{color:var(--dim);font-size:12px}
  .wrap{display:grid;grid-template-columns:340px 1fr;gap:0;min-height:calc(100vh - 51px)}
  .side{border-right:1px solid var(--line);padding:16px;overflow:auto}
  .main{padding:16px 20px;overflow:auto}
  h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--dim);margin:18px 0 8px}
  label{display:block;font-size:12px;color:var(--dim);margin:10px 0 3px}
  input,select,textarea{width:100%;background:#0c0e14;border:1px solid var(--line);color:var(--fg);
        border-radius:6px;padding:7px 9px;font:13px/1.4 var(--mono)}
  input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent)}
  .row{display:flex;gap:8px}.row>*{flex:1}
  .chk{display:flex;align-items:center;gap:7px;margin-top:10px;color:var(--fg)}.chk input{width:auto}
  button{background:var(--accent);color:#fff;border:0;border-radius:6px;padding:8px 12px;
        font-weight:600;cursor:pointer;font-size:13px}
  button.secondary{background:#232838;color:var(--fg)}
  button:disabled{opacity:.5;cursor:default}
  .btns{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px;margin-bottom:14px}
  table{border-collapse:collapse;width:100%;font-size:13px}
  th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
  th{color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.05em}
  .ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.dim{color:var(--dim)}
  .mono{font-family:var(--mono)}
  .verdict{font-weight:700;font-size:15px}
  pre{background:#0c0e14;border:1px solid var(--line);border-radius:6px;padding:10px;overflow:auto;
      font:12px/1.5 var(--mono);color:var(--dim);max-height:360px}
  .pill{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;border:1px solid var(--line)}
  .spin{display:inline-block;width:12px;height:12px;border:2px solid var(--line);border-top-color:var(--accent);
        border-radius:50%;animation:s .7s linear infinite;vertical-align:-2px}@keyframes s{to{transform:rotate(360deg)}}
  .muted{color:var(--dim);font-size:12px}
  a{color:var(--accent)}
</style></head>
<body>
<header><h1>PurpleSploit</h1><span class="tag">validation dashboard</span>
  <span id="status" class="tag" style="margin-left:auto"></span></header>
<div class="wrap">
  <div class="side">
    <h2>Connection</h2>
    <label>API token <span class="muted">(optional: only if the server runs --secure)</span></label>
    <input id="token" type="password" placeholder="leave blank unless --secure">
    <h2>Engagement</h2>
    <div class="row"><div><label>Domain</label><input id="domain" placeholder="corp.local"></div>
      <div><label>DC IP</label><input id="dc_ip" placeholder="10.0.0.10"></div></div>
    <label>User</label><input id="user" placeholder="alice">
    <label>Auth</label>
    <div class="row">
      <select id="authkind"><option value="password">password</option><option value="nt_hash">NT hash</option></select>
      <input id="secret" type="password" placeholder="secret / LM:NT">
    </div>
    <div class="row"><div><label>DNS server</label><input id="dns_server" placeholder="(defaults to DC)"></div>
      <div><label>Output dir</label><input id="output" placeholder="(server data dir)"></div></div>
    <div class="btns"><button class="secondary" onclick="saveEng()">Save engagement</button></div>
    <p class="muted" id="engnote"></p>
  </div>
  <div class="main">
    <div class="card">
      <h2 style="margin-top:0">Actions</h2>
      <div class="btns">
        <button onclick="run('ioc')">IOC readiness</button>
        <button onclick="run('discover')">Discover</button>
        <button onclick="run('creds')">Credentials</button>
      </div>
      <h2>Run a technique</h2>
      <div class="row">
        <select id="technique"><option value="">— load techniques —</option></select>
        <input id="target" placeholder="--target">
      </div>
      <div id="targethint" class="muted"></div>
      <label>Extra params (one per line, key=value)</label>
      <textarea id="params" rows="3" placeholder="impersonate=administrator"></textarea>
      <label class="chk"><input type="checkbox" id="allow_destructive"> allow destructive (mutating techniques)</label>
      <div class="btns"><button onclick="run('run')">Run technique</button>
        <button class="secondary" onclick="loadTechniques()">Reload techniques</button></div>
    </div>
    <div id="out"></div>
  </div>
</div>
<script>
const $=id=>document.getElementById(id);
const E=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function setStatus(t,busy){ $('status').innerHTML=(busy?'<span class="spin"></span> ':'')+E(t); }
function token(){ return $('token').value.trim(); }
function engBody(){
  const b={domain:$('domain').value.trim(), dc_ip:$('dc_ip').value.trim()};
  if($('user').value.trim()) b.user=$('user').value.trim();
  if($('secret').value){ b[$('authkind').value==='nt_hash'?'nt_hash':'password']=$('secret').value; }
  if($('dns_server').value.trim()) b.dns_server=$('dns_server').value.trim();
  // match the API: user->username
  if(b.user){ b.username=b.user; delete b.user; }
  return b;
}
function saveEng(){
  const keep={}; ['token','domain','dc_ip','user','authkind','dns_server','output'].forEach(k=>keep[k]=$(k).value);
  sessionStorage.setItem('ps_eng',JSON.stringify(keep)); $('engnote').textContent='saved to this browser session';
}
function loadEng(){
  try{const e=JSON.parse(sessionStorage.getItem('ps_eng')||'{}');
    Object.keys(e).forEach(k=>{if($(k)!=null)$(k).value=e[k];});}catch(_){}
}
async function api(path,method,body){
  // Token is OPTIONAL: sent when present, omitted when the server runs insecure (default).
  const t=token(); const hd={'Content-Type':'application/json'}; if(t) hd['Authorization']='Bearer '+t;
  const r=await fetch('/api/v1/validation'+path,{method:method||'GET',headers:hd,
    body:body?JSON.stringify(body):undefined});
  const text=await r.text(); let data; try{data=JSON.parse(text);}catch(_){data=text;}
  if(!r.ok){ const d=(data&&data.detail)||(data&&data.reason)||text||('HTTP '+r.status);
             throw new Error(typeof d==='string'?d:JSON.stringify(d)); }
  return data;
}
async function loadTechniques(){
  try{ const d=await api('/techniques');
    const sel=$('technique'); const cur=sel.value; sel.innerHTML='';
    (d.techniques||[]).forEach(t=>{const o=document.createElement('option');
      o.value=t.technique; o.textContent=t.technique; o.dataset.tp=t.target_param||''; sel.appendChild(o);});
    sel.value=cur; targetHint(); setStatus(d.count+' techniques');
  }catch(e){ setStatus(e.message); }
}
function targetHint(){ const o=$('technique').selectedOptions[0];
  $('targethint').textContent=o&&o.dataset.tp?('--target = '+o.dataset.tp):''; }
$('technique').addEventListener('change',targetHint);
function parseParams(){ const p={};
  $('params').value.split('\\n').forEach(l=>{l=l.trim(); const i=l.indexOf('=');
    if(i>0) p[l.slice(0,i).trim()]=l.slice(i+1).trim();}); return p; }

function out(html){ $('out').innerHTML=html; }
function kvTable(rows,cols){ let h='<table><tr>'+cols.map(c=>'<th>'+E(c)+'</th>').join('')+'</tr>';
  rows.forEach(r=>{h+='<tr>'+r.map(c=>'<td>'+c+'</td>').join('')+'</tr>';}); return h+'</table>'; }
const MARK=b=>b===true?'<span class="ok">✓</span>':b===false?'<span class="bad">✗</span>':'<span class="warn">?</span>';

function renderIoc(d){ out('<div class="card"><div class="verdict">IOC25 readiness — gate '+
  '<span class="'+(d.gate==='open'?'ok':'warn')+'">'+E(d.gate)+'</span></div>'+
  '<p class="muted">selected '+d.selected+' · registered '+d.registered+' · verified '+d.recipe_verified+
  ' · certified '+d.ioc_certified+'</p>'+
  kvTable((d.techniques||[]).map(t=>[E(t.technique),E(t.family),MARK(t.registered),MARK(t.recipe_verified),
    MARK(t.ioc_certified),E((t.required_variants||[]).join(', '))]),
    ['technique','family','reg','verified','certified','variants'])+'</div>'); }

function renderDiscover(d){ const rows=(d.discovery||[]).slice().sort((a,b)=>
   (a.unknown?1:a.viable?0:2)-(b.unknown?1:b.viable?0:2));
  const s=d.summary||{};
  out('<div class="card"><div class="verdict">Discovery '+(d.exploited&&d.exploited.length?'<span class="ok">(exploited)</span>':'<span class="dim">(read-only)</span>')+'</div>'+
  '<p class="muted">viable '+(s.viable||0)+' · eligible '+(s.eligible_for_autoexploit||0)+'</p>'+
  kvTable(rows.map(r=>[E(r.technique),r.unknown?MARK(null):MARK(!!r.viable),E(r.reason||'')]),
    ['technique','viable','why'])+
  (d.proposals&&d.proposals.length?'<p class="muted">'+d.proposals.length+' proposal(s) written</p>':'')+'</div>'); }

function renderRun(d){ const r=d.receipt||{}; const v=r.complete===true?'<span class="ok">PASS</span>':
    (r.terminal_fact==null&&!(r.steps||[]).length?'<span class="warn">INCONCLUSIVE</span>':'<span class="bad">NOT PROVEN</span>');
  let h='<div class="card"><div class="verdict">'+E(d.technique)+' '+v+'</div>';
  const tf=r.terminal_fact; if(tf&&(tf.predicate||tf.kind)) h+='<p>'+MARK(tf.ok)+' '+E(tf.predicate||tf.kind)+
    (tf.impersonated?' <span class="dim">(as '+E(tf.impersonated)+')</span>':'')+'</p>';
  if((r.steps||[]).length){ h+='<table><tr><th>step</th><th></th></tr>';
    r.steps.forEach(s=>h+='<tr><td>'+E(s.name)+'</td><td>'+MARK(s.ok)+'</td></tr>'); h+='</table>'; }
  (r.errors||[]).forEach(e=>h+='<p class="bad">! '+E(e)+'</p>');
  out(h+'</div>'); }

function renderCreds(d){ const c=d.credentials||[];
  let h='<div class="card"><div class="verdict">Credential store</div>';
  if(!c.length){ out(h+'<p class="muted">no stored credentials (values are always masked)</p></div>'); return; }
  h+='<table><tr><th>#</th><th>principal</th><th>domain</th><th>type</th><th>source</th><th>secret</th></tr>';
  c.forEach((x,i)=>{ h+='<tr><td>'+i+'</td><td>'+E(x.principal)+'</td><td>'+E(x.domain)+'</td><td>'+E(x.secret_type)+
    '</td><td>'+E(x.source_technique)+'</td><td><button class="secondary" onclick="revealCred('+i+')">reveal</button> '+
    '<span id="rev'+i+'" class="mono"></span></td></tr>'; });
  out(h+'</table><p class="muted">reveal returns the live secret over this authenticated localhost session only</p></div>'); }
async function revealCred(i){ try{ const d=await api('/creds/reveal','POST',{index:i});
    $('rev'+i).innerHTML='<span class="bad">'+E(d.value)+'</span>'; setStatus('⚠ secret revealed');
  }catch(e){ $('rev'+i).textContent=e.message; } }

async function run(what){
  try{ setStatus('working…',true); out('');
    if(what==='ioc'){ renderIoc(await api('/ioc')); setStatus('done'); }
    else if(what==='creds'){ renderCreds(await api('/creds/list','POST',{})); setStatus('done'); }
    else if(what==='discover'){ renderDiscover(await api('/discover','POST',engBody())); setStatus('done'); }
    else if(what==='run'){ const tech=$('technique').value; if(!tech){ setStatus('pick a technique'); return; }
      const body=engBody(); const tgt=$('target').value.trim(); if(tgt) body.target=tgt;
      body.params=parseParams(); body.allow_destructive=$('allow_destructive').checked;
      await runJob(tech, body); }
  }catch(e){ setStatus(e.message); out('<div class="card bad">'+E(e.message)+'</div>'); }
}
// --- S2: async job with live streaming + destructive-gate approval ---
async function runJob(tech, body){
  const d=await api('/jobs/run/'+encodeURIComponent(tech),'POST',body);
  out('<div class="card"><div class="verdict" id="jobhead">'+E(tech)+' <span class="dim">running…</span></div>'+
      '<div id="joblog" class="mono muted" style="white-space:pre-wrap;margin-top:6px"></div>'+
      '<div id="jobgate"></div></div>');
  await streamJob(d.id, tech);
}
function logLine(t){ const l=$('joblog'); if(l) l.textContent += t+'\\n'; }
async function streamJob(jid, tech){
  try{
    const sh={}; const st=token(); if(st) sh['Authorization']='Bearer '+st;
    const resp=await fetch('/api/v1/validation/jobs/'+jid+'/stream',{headers:sh});
    const rd=resp.body.getReader(), dec=new TextDecoder(); let buf='';
    while(true){ const r=await rd.read(); if(r.done) break; buf+=dec.decode(r.value,{stream:true});
      let i; while((i=buf.indexOf('\\n\\n'))>=0){ handleFrame(buf.slice(0,i),jid); buf=buf.slice(i+2); } }
  }catch(e){ logLine('stream error: '+e.message); }
  try{ finishJob(await api('/jobs/'+jid), tech); }catch(e){ setStatus(e.message); }
}
function handleFrame(frame,jid){ let ev='message',data='';
  frame.split('\\n').forEach(l=>{ if(l.indexOf('event:')===0) ev=l.slice(6).trim(); else if(l.indexOf('data:')===0) data=l.slice(5).trim(); });
  let o={}; try{o=JSON.parse(data);}catch(_){}
  if(ev==='step'||ev==='status'||ev==='gate'||ev==='done') logLine(o.message||ev);
  if(ev==='gate'&&String(o.message||'').indexOf('needs approval')>=0) showGate(jid,o.message);
  if(ev==='gate'&&(o.message==='approved'||o.message==='denied')){ const g=$('jobgate'); if(g) g.innerHTML='<span class="muted">gate '+E(o.message)+'</span>'; }
}
function showGate(jid,msg){ const g=$('jobgate'); if(!g) return;
  g.innerHTML='<div class="card warn" style="margin-top:8px;border-color:var(--warn)"><b class="warn">⚠ Destructive op needs approval</b><br>'+E(msg)+
    '<div class="btns"><button onclick="decide(\\''+jid+'\\',true)">Approve</button>'+
    '<button class="secondary" onclick="decide(\\''+jid+'\\',false)">Deny</button></div></div>'; }
async function decide(jid,ok){ try{ await api('/jobs/'+jid+'/approve','POST',{approve:ok});
  $('jobgate').innerHTML='<span class="muted">'+(ok?'approved':'denied')+'</span>'; }catch(e){ setStatus(e.message);} }
function finishJob(s,tech){ setStatus(s.status);
  const r=(s.result||{}); renderRun({technique:tech, receipt:(r.receipt||{})});
  // A failed job has no result: show the REAL failure message (not a blank INCONCLUSIVE).
  if(s.error){ $('out').insertAdjacentHTML('beforeend','<div class="card bad">! '+E(s.error)+'</div>'); } }
loadEng();
loadTechniques();   // read-only metadata: loads with or without a token
</script></body></html>"""
