// Validation portal page — drives /api/v1/validation/* (mounted into the portal).
// Uses the portal's bearer token (localStorage 'purplesploit_api_token'), with an
// override field. Secret-safe: values only ever come back from the explicit reveal.
'use strict';
const $ = id => document.getElementById(id);
const E = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;' }[c]));
const BADGE = (ok) => ok === true ? '<span class="badge badge-success">yes</span>'
  : ok === false ? '<span class="badge badge-danger">no</span>' : '<span class="badge badge-warning">?</span>';
function setStatus(t) { $('status').textContent = t || ''; }
function token() { return ($('token').value.trim()) || localStorage.getItem('purplesploit_api_token') || ''; }

function tab(name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'p-' + name));
}
function engBody() {
  const b = { domain: $('domain').value.trim(), dc_ip: $('dc_ip').value.trim() };
  if ($('user').value.trim()) b.username = $('user').value.trim();
  if ($('secret').value) b[$('authkind').value === 'nt_hash' ? 'nt_hash' : 'password'] = $('secret').value;
  if ($('dns_server').value.trim()) b.dns_server = $('dns_server').value.trim();
  return b;
}
function saveEng() {
  if ($('token').value.trim()) localStorage.setItem('purplesploit_api_token', $('token').value.trim());
  const keep = {}; ['domain','dc_ip','user','authkind','dns_server'].forEach(k => keep[k] = $(k).value);
  localStorage.setItem('ps_val_eng', JSON.stringify(keep)); setStatus('saved');
}
function loadEng() {
  const t = localStorage.getItem('purplesploit_api_token'); if (t) $('token').value = t;
  try { const e = JSON.parse(localStorage.getItem('ps_val_eng') || '{}');
    Object.keys(e).forEach(k => { if ($(k) != null) $(k).value = e[k]; }); } catch (_) {}
}
async function api(path, method, body) {
  // Token is OPTIONAL: sent when present, omitted when the server runs --insecure.
  const t = token();
  const headers = { 'Content-Type': 'application/json' };
  if (t) headers['Authorization'] = 'Bearer ' + t;
  const r = await fetch('/api/v1/validation' + path, { method: method || 'GET', headers,
    body: body ? JSON.stringify(body) : undefined });
  const txt = await r.text(); let d; try { d = JSON.parse(txt); } catch (_) { d = txt; }
  if (!r.ok) { const m = (d && (d.detail || d.reason)) || txt || ('HTTP ' + r.status);
    throw new Error(typeof m === 'string' ? m : JSON.stringify(m)); }
  return d;
}
function table(cols, rows) {
  let h = '<table class="data-table"><thead><tr>' + cols.map(c => '<th>' + E(c) + '</th>').join('') + '</tr></thead><tbody>';
  rows.forEach(r => h += '<tr>' + r.map(c => '<td>' + c + '</td>').join('') + '</tr>');
  return h + '</tbody></table>';
}

async function loadTechniques() {
  try { const d = await api('/techniques'); const sel = $('technique'); const cur = sel.value; sel.innerHTML = '';
    d.techniques.forEach(t => { const o = document.createElement('option');
      o.value = t.technique; o.textContent = t.technique; o.dataset.tp = t.target_param || ''; sel.appendChild(o); });
    sel.value = cur; targetHint(); setStatus(d.count + ' techniques');
  } catch (e) { setStatus(e.message); }
}
function targetHint() { const o = $('technique').selectedOptions[0];
  $('targethint').textContent = o && o.dataset.tp ? ('--target = ' + o.dataset.tp) : ''; }
function params() { const p = {}; $('params').value.split('\n').forEach(l => { l = l.trim();
  const i = l.indexOf('='); if (i > 0) p[l.slice(0, i).trim()] = l.slice(i + 1).trim(); }); return p; }

async function doIoc() { try { setStatus('…'); const d = await api('/ioc');
  const sc = (label, v, cls) => '<div class="stat-card ' + (cls || '') + '"><div class="stat-value">' + v + '</div><div class="stat-label">' + label + '</div></div>';
  let h = '<div class="stats-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:10px 0">'
    + sc('selected', d.selected) + sc('registered', d.registered) + sc('verified', d.recipe_verified)
    + sc('certified', d.ioc_certified, d.ioc_certified ? '' : 'warning') + '</div>';
  h += '<p class="mut">gate: <b>' + E(d.gate) + '</b> — ' + E(d.gate_reason || '') + '</p>';
  h += table(['technique','family','registered','verified','certified','variants'],
    d.techniques.map(t => [E(t.technique), E(t.family), BADGE(t.registered), BADGE(t.recipe_verified),
      BADGE(t.ioc_certified), E((t.required_variants || []).join(', '))]));
  $('ioc-out').innerHTML = h; setStatus('done'); } catch (e) { setStatus(e.message); } }

async function doDiscover() { try { setStatus('discovering…');
  const b = engBody(); if ($('proposals').checked) { b.proposals = true; b.as_cred = (b.username || '') + '@' + b.domain; b.scope_domain = b.domain; }
  const d = await api('/discover', 'POST', b);
  const rows = (d.discovery || []).slice().sort((a, c) => (a.unknown ? 1 : a.viable ? 0 : 2) - (c.unknown ? 1 : c.viable ? 0 : 2));
  const s = d.summary || {};
  let h = '<p class="mut">viable ' + (s.viable || 0) + ' · eligible ' + (s.eligible_for_autoexploit || 0) + '</p>';
  h += table(['technique','viable','why',''], rows.map(r => [E(r.technique),
    r.unknown ? BADGE(null) : BADGE(!!r.viable), E(r.reason || ''),
    '<button class="btn btn-secondary" onclick="prefill(\'' + E(r.technique) + '\')">→ Run</button>']));
  if (d.proposals && d.proposals.length) h += '<p class="mut">' + d.proposals.length + ' proposal(s) written to the server run dir</p>';
  $('discover-out').innerHTML = h; setStatus('done'); } catch (e) { setStatus(e.message); $('discover-out').innerHTML = '<p class="bad">' + E(e.message) + '</p>'; } }
function prefill(tech) { tab('run'); $('technique').value = tech; targetHint(); $('target').focus(); }

// --- streamed run with gate approval ---
async function doRun() { const tech = $('technique').value; if (!tech) { setStatus('pick a technique'); return; }
  const b = engBody(); const tgt = $('target').value.trim(); if (tgt) b.target = tgt;
  b.params = params(); b.allow_destructive = $('allow_destructive').checked;
  try { setStatus('submitting…'); const d = await api('/jobs/run/' + encodeURIComponent(tech), 'POST', b);
    $('run-out').innerHTML = '<div class="verdict" id="jh">' + E(tech) + ' <span class="mut">running…</span></div>'
      + '<div class="log" id="jlog"></div><div id="jgate"></div>';
    await streamJob(d.id, tech);
  } catch (e) { setStatus(e.message); $('run-out').innerHTML = '<p class="bad">' + E(e.message) + '</p>'; } }
function jlog(t) { const l = $('jlog'); if (l) { l.textContent += t + '\n'; l.scrollTop = l.scrollHeight; } }
async function streamJob(jid, tech) {
  try { const sh = {}; const st = token(); if (st) sh['Authorization'] = 'Bearer ' + st;
    const resp = await fetch('/api/v1/validation/jobs/' + jid + '/stream', { headers: sh });
    const rd = resp.body.getReader(), dec = new TextDecoder(); let buf = '';
    while (true) { const r = await rd.read(); if (r.done) break; buf += dec.decode(r.value, { stream: true });
      let i; while ((i = buf.indexOf('\n\n')) >= 0) { frame(buf.slice(0, i), jid); buf = buf.slice(i + 2); } }
  } catch (e) { jlog('stream error: ' + e.message); }
  try { finish(await api('/jobs/' + jid), tech); } catch (e) { setStatus(e.message); } }
function frame(f, jid) { let ev = 'message', data = '';
  f.split('\n').forEach(l => { if (l.indexOf('event:') === 0) ev = l.slice(6).trim(); else if (l.indexOf('data:') === 0) data = l.slice(5).trim(); });
  let o = {}; try { o = JSON.parse(data); } catch (_) {}
  if (['step','status','gate','done'].includes(ev)) jlog(o.message || ev);
  if (ev === 'gate' && String(o.message || '').indexOf('needs approval') >= 0) gate(jid, o.message);
  if (ev === 'gate' && (o.message === 'approved' || o.message === 'denied')) $('jgate').innerHTML = '<span class="mut">gate ' + E(o.message) + '</span>'; }
function gate(jid, msg) { $('jgate').innerHTML = '<div class="card" style="border-color:var(--warning-color);margin-top:8px">'
  + '<b class="warn">⚠ Destructive op needs approval</b><br>' + E(msg)
  + '<div class="btnrow"><button class="btn btn-primary" onclick="decide(\'' + jid + '\',true)">Approve</button>'
  + '<button class="btn btn-secondary" onclick="decide(\'' + jid + '\',false)">Deny</button></div></div>'; }
async function decide(jid, ok) { try { await api('/jobs/' + jid + '/approve', 'POST', { approve: ok });
  $('jgate').innerHTML = '<span class="mut">' + (ok ? 'approved' : 'denied') + '</span>'; } catch (e) { setStatus(e.message); } }
function finish(s, tech) { setStatus(s.status); const r = (s.result || {}).receipt || {};
  const v = r.complete === true ? '<span class="ok">PASS</span>'
    : (r.terminal_fact == null && !(r.steps || []).length ? '<span class="warn">INCONCLUSIVE</span>' : '<span class="bad">NOT PROVEN</span>');
  let h = '<div class="verdict">' + E(tech) + ' ' + v + '</div>';
  const tf = r.terminal_fact; if (tf && (tf.predicate || tf.kind)) h += '<p>' + (tf.ok ? '✔' : '✘') + ' ' + E(tf.predicate || tf.kind)
    + (tf.impersonated ? ' <span class="mut">(as ' + E(tf.impersonated) + ')</span>' : '') + '</p>';
  if ((r.steps || []).length) h += table(['step', ''], r.steps.map(s2 => [E(s2.name), s2.ok ? '<span class="ok">✔</span>' : '<span class="bad">✘</span>']));
  (r.errors || []).forEach(e => h += '<p class="bad">! ' + E(e) + '</p>');
  $('run-out').innerHTML = '<div class="log" id="jlog">' + ($('jlog') ? $('jlog').textContent : '') + '</div>' + h; }

async function doAutopwn() { try { setStatus('planning…'); const d = await api('/autopwn', 'POST', engBody());
  const path = d.executed_path || d.projected_path || [];
  let h = '<p class="mut">status: <b>' + E(d.status || '?') + '</b>' + (d.goal_status ? ' · goal ' + E(d.goal_status) : '') + '</p>';
  if (path.length) h += table(['#','technique','target','reaches goal'], path.map((hop, i) =>
    [i + 1, E(hop.technique || '?'), E(hop.target || ''), hop.would_reach_goal ? BADGE(true) : BADGE(false)]));
  else h += '<p class="mut">no path projected</p>';
  (d.errors || []).forEach(e => h += '<p class="bad">! ' + E(e) + '</p>');
  $('autopwn-out').innerHTML = h; setStatus('done'); } catch (e) { setStatus(e.message); $('autopwn-out').innerHTML = '<p class="bad">' + E(e.message) + '</p>'; } }

async function doAdcs(vuln) { try { setStatus('…'); const d = await api('/adcs/inventory', 'POST', Object.assign(engBody(), { vulnerable_only: vuln }));
  let h = '<p class="mut">status: <b>' + E(d.status) + '</b>' + (d.reason ? ' — ' + E(d.reason) : '')
    + ' · CAs ' + (d.ca_count || 0) + ' · templates ' + (d.template_count || 0) + ' · vulnerable ' + (d.vulnerable_template_count || 0) + '</p>';
  const tmpls = (d.certificate_templates || []).filter(t => (t.esc || []).length);
  if (tmpls.length) h += table(['template','ESC'], tmpls.map(t => ['<span class="bad">' + E(t.name || t.cn || '?') + '</span>', E((t.esc || []).join(', '))]));
  $('adcs-out').innerHTML = h; setStatus('done'); } catch (e) { setStatus(e.message); $('adcs-out').innerHTML = '<p class="bad">' + E(e.message) + '</p>'; } }
async function doCaInfo() { try { setStatus('…'); const d = await api('/adcs/ca-info', 'POST', engBody());
  $('adcs-out').innerHTML = '<p class="mut">status: <b>' + E(d.status) + '</b>' + (d.reason ? ' — ' + E(d.reason) : '') + '</p><pre class="log">'
    + E(JSON.stringify(d, null, 2).slice(0, 1600)) + '</pre>'; setStatus('done'); } catch (e) { setStatus(e.message); } }

async function doAddCred() { try { const b = { user: $('c_user').value.trim(), domain: $('c_domain').value.trim(),
    type: $('c_type').value, secret: $('c_secret').value };
  await api('/creds/add', 'POST', b); $('c_secret').value = ''; setStatus('credential added'); doCreds();
  } catch (e) { setStatus(e.message); } }
async function doCreds() { try { const d = await api('/creds/list', 'POST', {}); const c = d.credentials || [];
  if (!c.length) { $('creds-out').innerHTML = '<p class="mut">no stored credentials (values are masked)</p>'; return; }
  $('creds-out').innerHTML = table(['#','principal','domain','type','source','secret'],
    c.map((x, i) => [i, E(x.principal), E(x.domain), E(x.secret_type), E(x.source_technique),
      '<button class="btn btn-secondary" onclick="reveal(' + i + ')">reveal</button> <span id="rv' + i + '" class="mono"></span>']));
  } catch (e) { setStatus(e.message); } }
async function reveal(i) { try { const d = await api('/creds/reveal', 'POST', { index: i });
  $('rv' + i).innerHTML = '<span class="bad">' + E(d.value) + '</span>'; setStatus('⚠ secret revealed'); } catch (e) { $('rv' + i).textContent = e.message; } }

async function doJobs() { try { const d = await api('/jobs'); const j = d.jobs || [];
  if (!j.length) { $('jobs-out').innerHTML = '<p class="mut">no jobs this session</p>'; return; }
  $('jobs-out').innerHTML = table(['id','technique','status'], j.map(x =>
    ['<span class="mono">' + E(x.id) + '</span>', E(x.technique),
     '<span class="badge badge-' + (x.status === 'complete' ? 'success' : x.status === 'failed' ? 'danger' : 'info') + '">' + E(x.status) + '</span>']));
  } catch (e) { setStatus(e.message); } }

document.addEventListener('DOMContentLoaded', () => {
  loadEng(); $('technique').addEventListener('change', targetHint);
  if (token()) loadTechniques();
});
