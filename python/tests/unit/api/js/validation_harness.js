// Node harness: loads web/static/js/validation.js into a stubbed DOM and runs ONE scenario,
// printing a JSON object to stdout. Pure stubs -- no browser, no network, no server.
'use strict';
const fs = require('fs');
const vm = require('vm');

const [, , jsPath, scenario] = process.argv;
const els = {};
function el(id) {
  if (els[id]) return els[id];
  const e = { id, value: '', textContent: '', checked: false, disabled: false, dataset: {},
              options: [], children: [], style: {}, _cls: [], _h: {}, _html: '' };
  Object.defineProperty(e, 'innerHTML', {
    get() { return e._html; },
    set(v) { e._html = v; if (v === '') { e.options = []; e.children = []; } } });
  Object.defineProperty(e, 'selectedOptions', {
    get() { return e.options.filter(o => o.value === e.value).slice(0, 1); } });
  e.classList = { toggle() {}, add() {}, remove() {}, contains: c => e._cls.indexOf(c) >= 0 };
  e.addEventListener = (ev, fn) => { e._h[ev] = fn; };
  e.appendChild = o => { e.children.push(o); e.options.push(o); if (e.options.length === 1 && !e.value) e.value = o.value; };
  e.focus = () => {};
  return (els[id] = e);
}
const calls = [];
let routes = [];
function deferred() { let res; const p = new Promise(r => { res = r; }); return { p, res }; }
const document = {
  getElementById: id => Object.values(els).reverse().find(e => e.id === id) || el(id),
  createElement: tag => { const e = el('@' + Object.keys(els).length); e.tagName = tag; return e; },
  querySelectorAll: () => [],
  _h: {},
  addEventListener(ev, fn) { document._h[ev] = fn; },
};
function fetchStub(url, opts) {
  opts = opts || {};
  calls.push({ url, method: opts.method || 'GET', headers: opts.headers || {}, body: opts.body });
  const route = routes.find(r => url.indexOf(r.match) >= 0);
  const out = route ? route.reply(url, opts) : { status: 404, json: { detail: 'no route ' + url } };
  return Promise.resolve(out.then ? out : out).then(o => ({
    ok: (o.status || 200) < 400, status: o.status || 200,
    text: () => Promise.resolve(JSON.stringify(o.json === undefined ? {} : o.json)),
    body: o.frames ? { getReader() { let n = 0; return { async read() {
      return n < o.frames.length ? { done: false, value: new TextEncoder().encode(o.frames[n++]) } : { done: true };
    } }; } } : null }));
}
const ctx = vm.createContext({ document, fetch: fetchStub, console, setTimeout, clearTimeout,
  setInterval, clearInterval, JSON, Promise, TextDecoder, Map,
  localStorage: { getItem: () => null, setItem() {} } });
vm.runInContext(fs.readFileSync(jsPath, 'utf8'), ctx, { filename: 'validation.js' });
const run = code => vm.runInContext(code, ctx);
const tick = () => new Promise(r => setImmediate(r));
const unesc = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');

const TECHS = { techniques: [{ technique: 'KERBEROAST', target_param: 'principal' }, { technique: 'RBCD', target_param: 'delegate_to' }], count: 2 };

const S = {
  async adcs_inventory_real_counts() {
    routes = [{ match: '/adcs/inventory', reply: () => ({ json: { status: 'complete', ca_count: 1, template_count: 60, vulnerable_template_count: 6,
      certificate_authorities: [{ name: 'Issuing CA', dns_name: 'ca.local', esc: ['ESC6', 'ESC8', 'ESC11'] }],
      certificate_templates: Array.from({ length: 60 }, (_, i) => ({ name: i === 7 ? '<unsafe>' : 'Template' + i, certificate_authorities: ['Issuing CA'], esc: i < 6 ? ['ESC1'] : [] })) } }) }];
    await run('doAdcs(false)'); return { html: el('adcs-out').innerHTML };
  },
  async adcs_ca_reference_counts() {
    routes = [{ match: '/adcs/ca-info', reply: () => ({ json: { status: 'complete', ca_count: 2, published_template_refs: 40, certificate_authorities: [] } }) }];
    await run('doCaInfo()'); return { html: el('adcs-out').innerHTML };
  },
  async registry_catalog_and_form() {
    const caps = [{ id: 'validation/LAPS', name: 'LAPS', category: 'secrets', surface_kind: 'technique', execution_mode: 'sync' },
      { id: 'aranum/fleet-privesc', name: 'Fleet', category: 'local_privesc', surface_kind: 'aranum', execution_mode: 'background' },
      { id: 'custom/secrets-scan', name: 'Secrets scan', category: 'secrets', surface_kind: 'custom', execution_mode: 'sync' }];
    routes = [{ match: '/capabilities', reply: () => ({ json: { capabilities: caps } }) },
      { match: '/prepare', reply: () => ({ json: { id: 'validation/LAPS', cred_requirements: ['credential'], params: [
        { name: 'host', kind: 'target_host', required: true, description: '<host>', default: null },
        { name: 'count', kind: 'int', default: 2, description: 'Count' },
        { name: 'enabled', kind: 'bool', default: false, description: 'Enabled' },
        { name: 'mode', kind: 'str', choices: ['a', 'b'], default: 'b', description: 'Mode' },
        { name: 'PASSWORD', kind: 'str', secret: true, default: 'SECRET-DEFAULT', resolved: true, description: 'Secret' },
        { name: 'hosts', kind: 'list', default: ['dc01'], description: 'Hosts' }] } }) }];
    await run('loadCatalog()');
    const groups = el('capability').children.filter(e => e.tagName === 'optgroup').map(g => ({ label: g.label, ids: g.children.map(c => c.value) }));
    el('capability').value = 'validation/LAPS'; el('domain').value = 'corp.local'; el('dc_ip').value = '10.0.0.1';
    await run('prepareCapability()');
    const fields = Array.from({ length: 6 }, (_, i) => { const e = document.getElementById('cap-param-' + i); return { value: e.value, type: e.type, tag: e.tagName, required: e.required }; });
    return { groups, fields, enabled: !el('cap-run').disabled, headers: calls.map(c => c.headers) };
  },
  async registry_run_and_stream() {
    await S.registry_catalog_and_form();
    document.getElementById('cap-param-0').value = 'dc01'; document.getElementById('cap-param-4').value = 'INPUT-SECRET';
    el('cap-credential').value = 'store'; el('cap-selector').value = '0';
    await run('prepareCapability()');
    document.getElementById('cap-param-0').value = 'dc01'; document.getElementById('cap-param-4').value = 'INPUT-SECRET';
    const result = { capability_id: 'validation/LAPS', surface_kind: 'technique', job_id: 'public-id', status: 'complete', result: { terminal_ok: true, step_count: 1 } };
    routes.push({ match: '/run', reply: () => ({ json: { id: 'job123', status: 'queued' } }) },
      { match: '/stream', reply: () => ({ frames: ['event: step\ndata: {"message":"command ', 'started"}\n\nevent: done\ndata: {"message":"finished"}\n\n'] }) },
      { match: '/jobs/job123', reply: () => ({ json: { status: 'complete', result } }) });
    await run('runCapability()');
    return { sent: JSON.parse(calls.find(c => c.url.endsWith('/run')).body), html: el('cap-result').innerHTML,
      log: el('cap-log').textContent, urls: calls.map(c => c.url), disabled: el('cap-run').disabled };
  },
  async registry_stale_form_and_gate() {
    await S.registry_catalog_and_form();
    el('cap-target').value = 'other-host'; await run('runCapability()');
    const error = el('cap-result').textContent;
    run('registryFrame(\'event: gate\\ndata: {"message":"destructive op needs approval"}\', "gate123")');
    routes.push({ match: '/approve', reply: () => ({ json: { ok: true } }) });
    const buttons = el('cap-gate').children.filter(e => e.tagName === 'button');
    await buttons[1]._h.click();
    return { error, sent: calls.filter(c => c.url.endsWith('/run')).length,
      approval: calls.find(c => c.url.endsWith('/approve')) };
  },
  async boot_no_token() {                       // M3: techniques load with NO token
    routes = [{ match: '/techniques', reply: () => ({ json: TECHS }) }];
    await document._h.DOMContentLoaded(); await tick();
    return { calls: calls.map(c => c.url), headers: calls.map(c => c.headers),
             options: el('technique').options.map(o => o.value) };
  },
  async prefill_loads_list() {                  // Discover -> Run prefill works even if the list was empty
    routes = [{ match: '/techniques', reply: () => ({ json: TECHS }) }];
    await run("prefill('RBCD')");
    return { value: el('technique').value, hint: el('targethint').textContent };
  },
  async finish_failed_job() {                   // M2: s.error shown when result is null
    el('jlog').textContent = 'running x';
    run("finish({status:'failed', result:null, error:'ValueError: target is required <b>'}, 'KERBEROAST')");
    return { html: el('run-out').innerHTML };
  },
  async finish_complete_job() {
    run("finish({status:'complete', error:null, result:{receipt:{complete:true,steps:[{name:'s1',ok:true}]}}}, 'RBCD')");
    return { html: el('run-out').innerHTML };
  },
  async ca_info_valid_json() {                  // L16: never render truncated/invalid JSON
    const big = { status: 'ok', cas: Array.from({ length: 500 }, (_, i) => ({ name: 'CA' + i, blob: 'x'.repeat(900) })) };
    routes = [{ match: '/adcs/ca-info', reply: () => ({ json: big }) }];
    await run("doCaInfo()");
    const h = el('adcs-out').innerHTML; const m = h.match(/<pre class="log">([\s\S]*?)<\/pre>/);
    let valid = false, n = 0; try { n = JSON.parse(unesc(m[1])).cas.length; valid = true; } catch (e) {}
    return { valid, items: n, note: /abbreviated/.test(h) };
  },
  async discover_blank_user_with_proposals() {  // M4: refuse "@domain"; nothing is sent
    el('domain').value = 'corp.local'; el('dc_ip').value = '10.0.0.1'; el('user').value = ''; el('proposals').checked = true;
    routes = [{ match: '/discover', reply: () => ({ json: {} }) }];
    await run("doDiscover()");
    return { sent: calls.filter(c => c.url.indexOf('/discover') >= 0).length, out: el('discover-out').innerHTML };
  },
  async discover_sends_selector_and_shows_server_warning() {
    el('domain').value = 'corp.local'; el('dc_ip').value = '10.0.0.1'; el('user').value = 'alice'; el('secret').value = '';
    el('proposals').checked = true;
    routes = [{ match: '/discover', reply: () => ({ json: { discovery: [{ technique: 'KERBEROAST', viable: true, reason: 'r' }],
      summary: {}, acting_as: 'alice@corp.local',
      warnings: ['username alice was given with an empty secret: the run is UNAUTHENTICATED'] } }) }];
    await run("doDiscover()");
    const sent = JSON.parse(calls.find(c => c.url.indexOf('/discover') >= 0).body);
    return { sent, out: el('discover-out').innerHTML, warn: el('eng-warn').textContent, btn: el('btn-discover').disabled };
  },
  async discover_unresolved_selector_shows_server_reason() {   // MEDIUM-2: a 422 is shown, button released
    el('domain').value = 'corp.local'; el('dc_ip').value = '10.0.0.1'; el('user').value = 'alice'; el('secret').value = 'x';
    el('proposals').checked = true;
    routes = [{ match: '/discover', reply: () => ({ status: 422, json: { detail: 'as_cred_not_found: as_cred must name a credential already in the credential store' } }) }];
    await run("doDiscover()");
    return { out: el('discover-out').innerHTML, btn: el('btn-discover').disabled };
  },
  async discover_progress_indicator() {         // L16: spinner + elapsed while pending, button locked then released
    el('domain').value = 'd.local'; el('dc_ip').value = '10.0.0.1'; el('user').value = ''; el('proposals').checked = false;
    const d = deferred();
    routes = [{ match: '/discover', reply: () => d.p.then(() => ({ json: { discovery: [], summary: {} } })) }];
    const pending = run("doDiscover()"); await tick();
    const during = { html: el('discover-out').innerHTML, disabled: el('btn-discover').disabled };
    d.res(); await pending;
    return { during, after: { disabled: el('btn-discover').disabled, html: el('discover-out').innerHTML } };
  },
  async eng_warning_tracks_inputs() {           // M4: warn on username + empty secret
    el('user').value = 'alice'; el('secret').value = '';
    run("engBody()"); const w1 = el('eng-warn').textContent;
    el('secret').value = 'pw'; run("engBody()"); const w2 = el('eng-warn').textContent;
    el('user').value = ''; el('secret').value = ''; run("engBody()"); const w3 = el('eng-warn').textContent;
    return { w1, w2, w3 };
  },
  async tab_open_loads_jobs_and_creds() {       // L16: no manual Refresh
    routes = [{ match: '/jobs', reply: () => ({ json: { jobs: [] } }) },
              { match: '/creds/list', reply: () => ({ json: { credentials: [] } }) }];
    run("tab('jobs')"); await tick(); run("tab('creds')"); await tick();
    return { urls: calls.map(c => c.method + ' ' + c.url) };
  },
  async jobs_panel_cancel_and_error() {         // L16 + M2: per-job Cancel, real failure message
    el('p-jobs')._cls = [];                      // not the active panel -> no poll timer
    routes = [{ match: '/api/v1/validation/jobs', reply: () => ({ json: { jobs: [
      { id: 'aaaa1111', technique: 'RBCD', status: 'running', created_at: 2, error: null },
      { id: 'bbbb2222', technique: 'KERBEROAST', status: 'failed', created_at: 1, error: 'ValueError: <img onerror=x> no target' }] } }) }];
    await run("doJobs()");
    const html = el('jobs-out').innerHTML;
    return { html, cancelButtons: (html.match(/cancelJob\(/g) || []).length };
  },
  async cancel_job_posts() {
    routes = [{ match: '/cancel', reply: () => ({ json: { ok: true } }) }, { match: '/jobs', reply: () => ({ json: { jobs: [] } }) }];
    await run("cancelJob('aaaa1111')");
    return { call: calls.map(c => c.method + ' ' + c.url)[0] };
  },
  async token_optional_in_api() {               // insecure server: no Authorization header; token sent when entered
    routes = [{ match: '/ioc', reply: () => ({ json: { selected: 1, registered: 1, recipe_verified: 1, ioc_certified: 1, gate: 'open', techniques: [] } }) }];
    await run("doIoc()");
    el('token').value = 'tok-1234567890123456';
    await run("doIoc()");
    return { first: calls[0].headers, second: calls[1].headers };
  },
};

S[scenario]().then(r => { process.stdout.write(JSON.stringify(r)); process.exit(0); },
  e => { process.stderr.write(String(e && e.stack || e)); process.exit(1); });
