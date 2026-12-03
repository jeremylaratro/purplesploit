// Validation portal page — drives /api/v1/validation/* (mounted into the portal).
// The API token is OPTIONAL: the web surfaces run insecure (no token) by default, and the
// token field / localStorage 'purplesploit_api_token' is only used against a --secure
// server. Secret-safe: values only ever come back from the explicit reveal.
'use strict';
const $ = id => document.getElementById(id);
const E = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;' }[c]));
const BADGE = (ok) => ok === true ? '<span class="badge badge-success">yes</span>'
  : ok === false ? '<span class="badge badge-danger">no</span>' : '<span class="badge badge-warning">?</span>';
function setStatus(t) { $('status').textContent = t || ''; }
function token() { return ($('token').value.trim()) || localStorage.getItem('purplesploit_api_token') || ''; }

let jobsTimer = null;
function tab(name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'p-' + name));
  if (name !== 'jobs' && jobsTimer) { clearTimeout(jobsTimer); jobsTimer = null; }
  // Jobs / Credentials are populated on open (no manual Refresh needed).
  if (name === 'jobs') { doJobs(); loadRegistryJobs(); } else if (name === 'creds') doCreds();
}
// Identity guard: a username with an empty secret runs UNAUTHENTICATED -- say so loudly.
function authWarning() {
  const u = $('user').value.trim();
  return u && !$('secret').value
    ? '⚠ User "' + u + '" has no secret: requests will run UNAUTHENTICATED (results differ from an authenticated run).' : '';
}
function updateEngWarn() { const w = authWarning(), el = $('eng-warn'); if (el) el.textContent = w; return w; }
function engBody() {
  updateEngWarn();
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
async function api(path, method, body, base = '/api/v1/validation') {
  // Token is OPTIONAL: sent when present, omitted when the server runs --insecure.
  const t = token();
  const headers = { 'Content-Type': 'application/json' };
  if (t) headers['Authorization'] = 'Bearer ' + t;
  const r = await fetch(base + path, { method: method || 'GET', headers,
    body: body ? JSON.stringify(body) : undefined });
  const txt = await r.text(); let d; try { d = JSON.parse(txt); } catch (_) { d = txt; }
  if (!r.ok) { const m = (d && (d.detail || d.reason)) || txt || ('HTTP ' + r.status);
    throw new Error(typeof m === 'string' ? m : JSON.stringify(m)); }
  return d;
}
const registryApi = (path, method, body) => api(path, method, body, '/api/v1/registry');

// One catalog and one bound schema; capability names/parameters never select an
// execution implementation in the browser. The server always calls the broker.
let catalog = [], capabilityForm = null, capabilityBinding = '', formRevision = 0, registryRunning = false;
const registryActive = ['queued', 'running', 'awaiting_approval'];
async function loadCatalog() {
  try {
    const d = await registryApi('/capabilities'); catalog = d.capabilities || [];
    const sel = $('capability'), cur = sel.value; sel.innerHTML = '';
    const placeholder = document.createElement('option'); placeholder.value = ''; placeholder.textContent = '— select a capability —'; sel.appendChild(placeholder);
    const groups = new Map();
    catalog.forEach(c => { const k = c.surface_kind + ' / ' + c.category; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(c); });
    Array.from(groups.keys()).sort().forEach(k => {
      const group = document.createElement('optgroup'); group.label = k;
      groups.get(k).forEach(c => { const o = document.createElement('option'); o.value = c.id; o.textContent = c.name + ' [' + c.execution_mode + ']'; group.appendChild(o); });
      sel.appendChild(group);
    });
    sel.value = catalog.some(c => c.id === cur) ? cur : '';
    invalidateCapability(); $('cap-description').textContent = catalog.length + ' registered capabilities';
  } catch (e) { $('cap-description').textContent = 'Catalog unavailable: ' + e.message; }
}
function invalidateCapability() {
  formRevision++; capabilityForm = null; capabilityBinding = ''; $('cap-params').innerHTML = ''; $('cap-run').disabled = true;
  $('cap-requirements').textContent = 'Load parameters after changing target, credential, or engagement context.';
}
function capabilityBody() {
  const b = { id: $('capability').value, config: { domain: $('domain').value.trim(), dc_ip: $('dc_ip').value.trim() } };
  if ($('dns_server').value.trim()) b.config.dns_server = $('dns_server').value.trim();
  const target = $('cap-target').value.trim();
  if (target) {
    if (/^[{\[]/.test(target)) {
      try { b.target = JSON.parse(target); } catch (_) { throw new Error('Target must be valid JSON or a host / scope'); }
    } else b.target = b.id.startsWith('module/') ? { ip: target } : target;
  }
  const mode = $('cap-credential').value;
  if (mode === 'store') {
    if (!$('cap-selector').value.trim()) throw new Error('Enter a stored credential selector');
    b.credential = { selector: $('cap-selector').value.trim() };
  } else if (mode === 'supplied' || mode === 'engagement') {
    const supplied = mode === 'supplied';
    const username = $(supplied ? 'cap-user' : 'user').value.trim();
    const secret = $(supplied ? 'cap-secret' : 'secret').value;
    const domain = $(supplied ? 'cap-domain' : 'domain').value.trim();
    const kind = $(supplied ? 'cap-secret-kind' : 'authkind').value || 'password';
    if (username || secret) {
      b.credential = { username, domain }; if (secret) b.credential[kind] = secret;
    }
  }
  return b;
}
// Fingerprint non-secret context only. Secret edits invalidate the form via
// input/change listeners; no passwords/hashes are retained in browser state.
function bindingOf(b) {
  const c = b.credential || {};
  return JSON.stringify([b.id, b.config, b.target, c.selector, c.username, c.domain, $('cap-credential').value]);
}
async function prepareCapability() {
  invalidateCapability(); const revision = formRevision;
  if (!$('capability').value) return;
  try {
    const b = capabilityBody(), form = await registryApi('/prepare', 'POST', b);
    if (revision !== formRevision) return; // a late response must not bind a different selection
    capabilityForm = form; capabilityBinding = bindingOf(b);
    const spec = catalog.find(c => c.id === b.id) || {};
    $('cap-description').textContent = (spec.description || spec.name || b.id) + ' · ' + (spec.execution_mode || '');
    $('cap-requirements').textContent = 'Credential requirements: ' + (form.cred_requirements || []).join(', ');
    (form.params || []).forEach((p, i) => {
      const box = document.createElement('div'); box.className = 'field';
      const label = document.createElement('label'); label.htmlFor = 'cap-param-' + i;
      label.textContent = p.name + (p.required ? ' *' : '') + (p.resolved ? ' (resolved)' : ''); box.appendChild(label);
      const choices = p.secret ? null : p.choices;
      const input = document.createElement(!p.secret && ((choices && choices.length) || p.kind === 'bool') ? 'select' : p.kind === 'list' && !p.secret ? 'textarea' : 'input');
      input.id = 'cap-param-' + i;
      if (!p.secret && ((choices && choices.length) || p.kind === 'bool')) {
        const values = p.kind === 'bool' ? [true, false] : choices;
        const empty = document.createElement('option'); empty.value = ''; empty.textContent = '— default / unset —'; input.appendChild(empty);
        values.forEach((v, n) => { const option = document.createElement('option'); option.value = String(n); option.textContent = String(v); input.appendChild(option); });
        input.value = p.default == null ? '' : String(values.indexOf(p.default));
      } else {
        input.type = p.secret ? 'password' : (['int', 'port'].includes(p.kind) ? 'number' : 'text');
        input.autocomplete = p.secret ? 'new-password' : 'off';
        input.value = p.secret || p.default == null ? '' : (p.kind === 'list' && Array.isArray(p.default) ? JSON.stringify(p.default) : String(p.default));
        if (p.kind === 'port') { input.min = '1'; input.max = '65535'; }
        if (['int', 'port'].includes(p.kind)) input.step = '1';
      }
      input.required = !!p.required && !p.resolved && p.default == null;
      box.appendChild(input);
      const hint = document.createElement('div'); hint.className = 'hint'; hint.textContent = p.description + (p.rationale ? ' — ' + p.rationale : '') + (p.kind === 'list' ? ' (JSON array or comma-separated)' : ''); box.appendChild(hint);
      $('cap-params').appendChild(box);
    });
    $('cap-run').disabled = registryRunning;
  } catch (e) { if (revision === formRevision) $('cap-requirements').textContent = e.message; }
}
function capabilityInputs() {
  const inputs = {};
  (capabilityForm.params || []).forEach((p, i) => {
    const raw = $('cap-param-' + i).value; if (raw === '') return;
    if (!p.secret && p.kind === 'bool') inputs[p.name] = [true, false][Number(raw)];
    else if (!p.secret && p.choices && p.choices.length) inputs[p.name] = p.choices[Number(raw)];
    else if (p.kind === 'list') {
      try { inputs[p.name] = raw.trim().startsWith('[') ? JSON.parse(raw) : raw.split(',').map(v => v.trim()).filter(Boolean); }
      catch (_) { throw new Error('Invalid list: ' + p.name); }
      if (!Array.isArray(inputs[p.name])) throw new Error('Expected a list: ' + p.name);
    } else inputs[p.name] = raw; // canonical coercion/validation belongs to the broker
  });
  return inputs;
}
function renderCapabilityResult(result) {
  // Only the PUBLIC JobResult endpoint feeds this renderer. No private retrieval,
  // raw provider artifacts, command output, or credential values are requested.
  $('cap-result').innerHTML = '<div class="verdict">' + E(result.capability_id) + ' · ' + E(result.status) + '</div><pre class="log">' + E(boundedJson(result).text) + '</pre>';
  setStatus(result.status);
}
async function runCapability(event) {
  if (event) event.preventDefault();
  if (registryRunning) return;
  try {
    const b = capabilityBody();
    if (!capabilityForm || capabilityForm.id !== b.id || bindingOf(b) !== capabilityBinding) throw new Error('Load parameters for the current context first');
    b.inputs = capabilityInputs(); b.background = true; b.confirm_destructive = $('cap-confirm').checked;
    if ($('cap-engagement').value.trim()) b.engagement_id = $('cap-engagement').value.trim();
    if ($('cap-approval').value.trim()) b.approval_id = $('cap-approval').value.trim();
    registryRunning = true; $('cap-run').disabled = true; $('cap-log').textContent = ''; $('cap-gate').innerHTML = '';
    $('cap-result').textContent = 'Submitting…';
    const d = await registryApi('/run', 'POST', b);
    if (d.capability_id) renderCapabilityResult(d);
    else { $('cap-result').textContent = d.status || 'queued'; await watchCapabilityJob(d.id); }
  } catch (e) { $('cap-result').textContent = e.message; setStatus(e.message); }
  finally { registryRunning = false; $('cap-run').disabled = !capabilityForm; $('cap-job-actions').innerHTML = ''; }
}
function registryLog(message) { $('cap-log').textContent += message + '\n'; $('cap-log').scrollTop = $('cap-log').scrollHeight; }
function registryGate(jid, message) {
  const out = $('cap-gate'); out.innerHTML = '';
  const label = document.createElement('p'); label.textContent = message; out.appendChild(label);
  [true, false].forEach(approve => { const btn = document.createElement('button'); btn.type = 'button'; btn.className = 'btn btn-secondary'; btn.textContent = approve ? 'Approve run' : 'Deny';
    btn.addEventListener('click', async () => {
      try { await registryApi('/jobs/' + encodeURIComponent(jid) + '/approve', 'POST', { approve }); out.textContent = approve ? 'Approved' : 'Denied'; }
      catch (e) { setStatus(e.message); }
    }); out.appendChild(btn);
  });
}
async function registryCancel(jid) { try { await registryApi('/jobs/' + encodeURIComponent(jid) + '/cancel', 'POST', {}); registryLog('cancel requested; current work must return'); } catch (e) { setStatus(e.message); } }
async function watchCapabilityJob(jid) {
  const actions = $('cap-job-actions'); actions.innerHTML = '';
  const cancel = document.createElement('button'); cancel.type = 'button'; cancel.className = 'btn btn-secondary'; cancel.textContent = 'Cancel job'; cancel.addEventListener('click', () => registryCancel(jid)); actions.appendChild(cancel);
  const headers = {}; if (token()) headers.Authorization = 'Bearer ' + token();
  try {
    const response = await fetch('/api/v1/registry/jobs/' + encodeURIComponent(jid) + '/stream', { headers });
    if (!response.ok || !response.body) throw new Error('Stream unavailable');
    const reader = response.body.getReader(), decoder = new TextDecoder(); let buffer = '';
    while (true) {
      const r = await reader.read(); if (r.done) break;
      buffer += decoder.decode(r.value, { stream: true }).replace(/\r\n/g, '\n');
      let pos; while ((pos = buffer.indexOf('\n\n')) >= 0) {
        registryFrame(buffer.slice(0, pos), jid); buffer = buffer.slice(pos + 2);
      }
    }
  } catch (e) { registryLog(e.message + '; polling job status'); }
  // Poll after interruption as well as after a normal end. A broken stream is
  // never treated as a completed job, and pending gates remain actionable.
  while (true) {
    const snapshot = await registryApi('/jobs/' + encodeURIComponent(jid));
    if (!registryActive.includes(snapshot.status)) {
      if (snapshot.result) renderCapabilityResult(snapshot.result);
      else $('cap-result').textContent = snapshot.error || snapshot.status;
      $('cap-gate').innerHTML = ''; return;
    }
    $('cap-result').textContent = snapshot.status;
    if (snapshot.pending_gate) registryGate(jid, 'Destructive capability needs per-run approval');
    await new Promise(resolve => setTimeout(resolve, 1500));
  }
}
function registryFrame(frame, jid) {
  let event = '', data = '';
  frame.split('\n').forEach(line => { if (line.startsWith('event:')) event = line.slice(6).trim(); if (line.startsWith('data:')) data += line.slice(5).trim(); });
  let d; try { d = JSON.parse(data); } catch (_) { return; }
  if (['status', 'step', 'gate', 'done'].includes(event)) registryLog(d.message || event);
  if (event === 'status') { $('cap-result').textContent = d.message; setStatus(d.message); }
  if (event === 'gate') {
    if (String(d.message).includes('needs approval')) registryGate(jid, 'Destructive capability needs per-run approval');
    else $('cap-gate').textContent = d.message;
  }
}
async function loadRegistryJobs() {
  try {
    const d = await registryApi('/jobs'), out = $('registry-jobs-out'); if (!out) return;
    out.innerHTML = '<h4>Capability jobs</h4>';
    (d.jobs || []).forEach(job => { const row = document.createElement('div'); row.textContent = job.technique + ' · ' + job.status + ' ';
      const open = document.createElement('button'); open.className = 'btn btn-secondary'; open.textContent = 'Open';
      open.addEventListener('click', async () => { if (registryRunning) return; tab('catalog'); registryRunning = true; $('cap-run').disabled = true;
        try { await watchCapabilityJob(job.id); } catch (e) { setStatus(e.message); }
        finally { registryRunning = false; $('cap-run').disabled = !capabilityForm; $('cap-job-actions').innerHTML = ''; }
      }); row.appendChild(open); out.appendChild(row);
    });
  } catch (_) { /* Older standalone validation servers have no registry router. */ }
}
function table(cols, rows) {
  let h = '<table class="data-table"><thead><tr>' + cols.map(c => '<th>' + E(c) + '</th>').join('') + '</tr></thead><tbody>';
  rows.forEach(r => h += '<tr>' + r.map(c => '<td>' + c + '</td>').join('') + '</tr>');
  return '<div class="tbl">' + h + '</tbody></table></div>';   // wide tables scroll inside the card
}
// Long synchronous calls (Discover / Autopwn / ADCS): spinner + elapsed seconds, button locked.
function busy(outId, label, btnId) {
  const t0 = Date.now(), btn = btnId ? $(btnId) : null; if (btn) btn.disabled = true;
  const tick = () => { const s = Math.round((Date.now() - t0) / 1000);
    $(outId).innerHTML = '<p class="mut"><span class="spin"></span> ' + E(label) + '… ' + s
      + 's elapsed — large scans can take several minutes</p>'; setStatus(label + '… ' + s + 's'); };
  tick(); const h = setInterval(tick, 1000);
  return () => { clearInterval(h); if (btn) btn.disabled = false; };
}
// Pretty-print JSON that is ALWAYS valid: long arrays / strings are abbreviated structurally
// (never by slicing the text, which produced truncated, invalid JSON).
function boundedJson(v) {
  let cut = 0;
  const walk = x => {
    if (Array.isArray(x)) { const o = x.slice(0, 40).map(walk);
      if (x.length > 40) { cut++; o.push('… ' + (x.length - 40) + ' more item(s) not shown'); } return o; }
    if (x && typeof x === 'object') { const o = {}; Object.keys(x).forEach(k => o[k] = walk(x[k])); return o; }
    if (typeof x === 'string' && x.length > 400) { cut++; return x.slice(0, 400) + '… (' + (x.length - 400) + ' more chars)'; }
    return x; };
  const text = JSON.stringify(walk(v), null, 2);
  return { text: text, cut: cut };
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

async function doDiscover() {
  const b = engBody(), warns = [];
  if ($('proposals').checked) {
    // The proposal selector is "user@domain": a blank user would send the literal "@domain".
    if (!b.username) { const m = 'Proposals need a User (the credential selector would be "@' + b.domain + '"). Enter a user and secret.';
      setStatus(m); $('discover-out').innerHTML = '<p class="bad">' + E(m) + '</p>'; return; }
    b.proposals = true; b.as_cred = b.domain ? b.username + '@' + b.domain : b.username; b.scope_domain = b.domain;
  }
  const w = authWarning(); if (w) warns.push(w);
  const stop = busy('discover-out', 'discovering', 'btn-discover');
  try { const d = await api('/discover', 'POST', b); stop();
    if ((d.warnings || []).length) { warns.length = 0; d.warnings.forEach(x => warns.push('⚠ ' + x)); }   // server text is authoritative
    const rows = (d.discovery || []).slice().sort((a, c) => (a.unknown ? 1 : a.viable ? 0 : 2) - (c.unknown ? 1 : c.viable ? 0 : 2));
    const s = d.summary || {};
    let h = warns.map(x => '<p class="warn">' + E(x) + '</p>').join('');
    if (d.acting_as) h += '<p class="mut">scanned as the stored credential <b>' + E(d.acting_as) + '</b> (the as_cred selector, not the form secret)</p>';
    h += '<p class="mut">viable ' + (s.viable || 0) + ' · eligible ' + (s.eligible_for_autoexploit || 0) + '</p>';
    h += table(['technique','viable','why',''], rows.map(r => [E(r.technique),
      r.unknown ? BADGE(null) : BADGE(!!r.viable), E(r.reason || ''),
      '<button class="btn btn-secondary" onclick="prefill(\'' + E(r.technique) + '\')">→ Run</button>']));
    if (d.proposals && d.proposals.length) h += '<p class="mut">' + d.proposals.length + ' proposal(s) written to the server run dir</p>';
    $('discover-out').innerHTML = h; setStatus('done');
  } catch (e) { stop(); setStatus(e.message); $('discover-out').innerHTML = '<p class="bad">' + E(e.message) + '</p>'; } }
async function prefill(tech) { tab('run');
  // The technique list is read-only metadata and loads at page open; reload if it is missing.
  if (![].some.call($('technique').options, o => o.value === tech)) await loadTechniques();
  $('technique').value = tech; targetHint(); $('target').focus(); }

// --- streamed run with gate approval ---
async function doRun() { const tech = $('technique').value; if (!tech) { setStatus('pick a technique'); return; }
  const b = engBody(); const tgt = $('target').value.trim(); if (tgt) b.target = tgt;
  b.params = params(); b.allow_destructive = $('allow_destructive').checked;
  try { setStatus('submitting…'); const d = await api('/jobs/run/' + encodeURIComponent(tech), 'POST', b);
    $('run-out').innerHTML = '<div class="verdict" id="jh">' + E(tech) + ' <span class="mut">running…</span></div>'
      + '<div class="btnrow"><button class="btn btn-secondary" id="jcancel" title="Denies a pending gate; the job is marked cancelled once the current step returns" onclick="cancelJob(\'' + E(d.id) + '\')">Cancel job</button></div>'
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
async function cancelJob(jid) { try { await api('/jobs/' + encodeURIComponent(jid) + '/cancel', 'POST');
  jlog('cancel requested'); setStatus('cancel requested'); if ($('p-jobs').classList.contains('active')) doJobs();
  } catch (e) { setStatus(e.message); } }
function finish(s, tech) { setStatus(s.status); const r = (s.result || {}).receipt || {};
  let v;
  if (!s.result && s.error) v = '<span class="bad">FAILED</span>';
  else if (s.status === 'cancelled') v = '<span class="warn">CANCELLED</span>';
  else v = r.complete === true ? '<span class="ok">PASS</span>'
    : (r.terminal_fact == null && !(r.steps || []).length ? '<span class="warn">INCONCLUSIVE</span>' : '<span class="bad">NOT PROVEN</span>');
  let h = '<div class="verdict">' + E(tech) + ' ' + v + '</div>';
  // A failed job has no result: show the REAL failure message instead of a blank verdict.
  if (s.error) h += '<p class="bad">! ' + E(s.error) + '</p>';
  const tf = r.terminal_fact; if (tf && (tf.predicate || tf.kind)) h += '<p>' + (tf.ok ? '✔' : '✘') + ' ' + E(tf.predicate || tf.kind)
    + (tf.impersonated ? ' <span class="mut">(as ' + E(tf.impersonated) + ')</span>' : '') + '</p>';
  if ((r.steps || []).length) h += table(['step', ''], r.steps.map(s2 => [E(s2.name), s2.ok ? '<span class="ok">✔</span>' : '<span class="bad">✘</span>']));
  (r.errors || []).forEach(e => h += '<p class="bad">! ' + E(e) + '</p>');
  $('run-out').innerHTML = '<div class="log" id="jlog">' + ($('jlog') ? E($('jlog').textContent) : '') + '</div>' + h; }

async function doAutopwn() { const stop = busy('autopwn-out', 'planning', 'btn-autopwn'); try { const d = await api('/autopwn', 'POST', engBody()); stop();
  const path = d.executed_path || d.projected_path || [];
  let h = '<p class="mut">status: <b>' + E(d.status || '?') + '</b>' + (d.goal_status ? ' · goal ' + E(d.goal_status) : '') + '</p>';
  if (path.length) h += table(['#','technique','target','reaches goal'], path.map((hop, i) =>
    [i + 1, E(hop.technique || '?'), E(hop.target || ''), hop.would_reach_goal ? BADGE(true) : BADGE(false)]));
  else h += '<p class="mut">no path projected</p>';
  (d.errors || []).forEach(e => h += '<p class="bad">! ' + E(e) + '</p>');
  $('autopwn-out').innerHTML = h; setStatus('done'); } catch (e) { stop(); setStatus(e.message); $('autopwn-out').innerHTML = '<p class="bad">' + E(e.message) + '</p>'; } }

async function doAdcs(vuln) { const stop = busy('adcs-out', 'querying ADCS'); try { const d = await api('/adcs/inventory', 'POST', Object.assign(engBody(), { vulnerable_only: vuln })); stop();
  let h = adcsSummary(d);
  const cas = d.certificate_authorities || [], tmpls = d.certificate_templates || [];
  if (cas.length) h += '<h4>Certificate authorities</h4>' + adcsShowing(cas.length, d.ca_count)
    + table(['CA', 'host', 'ESC'], cas.slice(0, 50).map(c => [E(c.name || c.cn || '?'), E(c.dns_name || c.dns_host_name || ''), E((c.esc || []).join(', '))]));
  if (tmpls.length) h += '<h4>Certificate templates</h4>' + adcsShowing(tmpls.length, d.template_count)
    + table(['template','CA','ESC'], tmpls.slice(0, 50).map(t => [E(t.name || t.cn || '?'), E((t.certificate_authorities || []).join(', ')), E((t.esc || []).join(', '))]));
  $('adcs-out').innerHTML = h; setStatus('done'); } catch (e) { stop(); setStatus(e.message); $('adcs-out').innerHTML = '<p class="bad">' + E(e.message) + '</p>'; } }
function adcsShowing(length, total) {
  const shown = Math.min(length, 50), count = total == null ? length : Math.max(length, total);
  return shown < count ? '<p class="hint">showing ' + shown + ' of ' + E(count) + '</p>' : '';
}
function adcsSummary(d) {
  const templates = d.certificate_templates;
  let h = '<p class="mut">status: <b>' + E(d.status) + '</b>' + (d.reason ? ' — ' + E(d.reason) : '')
    + ' · CAs ' + E(d.ca_count == null ? (d.certificate_authorities || []).length : d.ca_count);
  if (d.published_template_refs != null) h += ' · published template refs ' + E(d.published_template_refs);
  if (templates || d.template_count != null) h += ' · templates ' + E(d.template_count == null ? templates.length : d.template_count)
    + ' · vulnerable templates ' + E(d.vulnerable_template_count == null ? (templates || []).filter(t => (t.esc || []).length).length : d.vulnerable_template_count);
  const cas = d.certificate_authorities || [];
  if (cas.some(c => (c.esc || []).length)) h += ' · CAs with ESC ' + cas.filter(c => (c.esc || []).length).length;
  return h + '</p>';
}
async function doCaInfo() { const stop = busy('adcs-out', 'querying CA'); try { const d = await api('/adcs/ca-info', 'POST', engBody()); stop();
  const j = boundedJson(d);
  $('adcs-out').innerHTML = adcsSummary(d) + '<pre class="log">'
    + E(j.text) + '</pre>' + (j.cut ? '<p class="hint">' + j.cut + ' long list(s)/string(s) abbreviated; the JSON above is complete and valid.</p>' : '');
  setStatus('done'); } catch (e) { stop(); setStatus(e.message); $('adcs-out').innerHTML = '<p class="bad">' + E(e.message) + '</p>'; } }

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

const ACTIVE = ['queued', 'running', 'awaiting_approval'];
async function doJobs() { if (jobsTimer) { clearTimeout(jobsTimer); jobsTimer = null; }
  try { const d = await api('/jobs'); const j = d.jobs || [];
  if (!j.length) { $('jobs-out').innerHTML = '<p class="mut">no jobs this session</p>'; return; }
  $('jobs-out').innerHTML = table(['id','technique','status','detail',''], j.map(x =>
    ['<span class="mono">' + E(x.id) + '</span>', E(x.technique),
     '<span class="badge badge-' + (x.status === 'complete' ? 'success' : x.status === 'failed' ? 'danger' : 'info') + '">' + E(x.status) + '</span>',
     x.error ? '<span class="bad">' + E(x.error) + '</span>' : '',
     ACTIVE.indexOf(x.status) >= 0 ? '<button class="btn btn-secondary" onclick="cancelJob(\'' + E(x.id) + '\')">Cancel</button>' : '']));
  // keep the panel live while anything is still running
  if (j.some(x => ACTIVE.indexOf(x.status) >= 0) && $('p-jobs').classList.contains('active')) jobsTimer = setTimeout(doJobs, 2000);
  } catch (e) { setStatus(e.message); } }

document.addEventListener('DOMContentLoaded', () => {
  loadEng(); $('technique').addEventListener('change', targetHint);
  ['user', 'secret', 'authkind'].forEach(id => { const el = $(id); if (el) el.addEventListener('input', updateEngWarn); });
  updateEngWarn();
  loadTechniques();          // read-only metadata: loads with or without a token (Discover -> Run prefill)
  loadCatalog();
  $('cap-form').addEventListener('submit', runCapability);
  $('capability').addEventListener('change', prepareCapability);
  ['domain', 'dc_ip', 'dns_server', 'user', 'secret', 'authkind', 'cap-target', 'cap-selector', 'cap-user', 'cap-domain', 'cap-secret', 'cap-secret-kind'].forEach(id => {
    $(id).addEventListener('input', invalidateCapability); $(id).addEventListener('change', invalidateCapability);
  });
  $('cap-credential').addEventListener('change', () => { $('cap-supplied').hidden = $('cap-credential').value !== 'supplied'; invalidateCapability(); });
});
