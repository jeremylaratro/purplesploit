"use strict";

if ("scrollRestoration" in history) history.scrollRestoration = "manual";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = {
  view: "overview", targets: [], credentials: [], services: [], jobs: [],
  capabilities: [], surfaces: [], techniques: [], importers: [], selectedCapability: null,
  registryContext: { target: "", credential: "" },
};
let capabilityDraftTimer = null;

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

function tokenHeaders(extra = {}) {
  const token = localStorage.getItem("purplesploit_api_token");
  return token ? { ...extra, Authorization: `Bearer ${token}` } : extra;
}

async function request(path, options = {}) {
  const headers = tokenHeaders(options.body instanceof FormData ? {} : { "Content-Type": "application/json" });
  const response = await fetch(path, { ...options, headers: { ...headers, ...(options.headers || {}) } });
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("json") ? await response.json() : await response.text();
  if (!response.ok) {
    const detail = typeof body === "object" ? (body.detail || JSON.stringify(body)) : body;
    throw new Error(detail || `${response.status} ${response.statusText}`);
  }
  return body;
}

const api = {
  get: path => request(path),
  post: (path, value = {}) => request(path, { method: "POST", body: value instanceof FormData ? value : JSON.stringify(value) }),
  put: (path, value) => request(path, { method: "PUT", body: JSON.stringify(value) }),
  delete: path => request(path, { method: "DELETE" }),
};

function toast(message, type = "info") {
  const item = document.createElement("div");
  item.className = `toast ${type}`;
  item.textContent = message;
  $("#toast-region").append(item);
  window.setTimeout(() => item.remove(), 4500);
}

function empty(message) {
  return `<div class="empty-state">${escapeHtml(message)}</div>`;
}

function badge(value, kind = "") {
  return `<span class="badge ${kind}">${escapeHtml(value)}</span>`;
}

function table(headers, rows) {
  if (!rows.length) return empty("No records yet.");
  return `<div class="table-wrap"><table><thead><tr>${headers.map(item => `<th>${escapeHtml(item)}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
}

function renderCapabilityResult(value) {
  const findings = Array.isArray(value?.result?.findings) ? value.result.findings : [];
  if (!findings.length) return `<pre class="terminal-output compact-result">${escapeHtml(JSON.stringify(value, null, 2))}</pre>`;
  const severityKind = severity => severity === "critical" ? "danger" : severity === "warn" ? "warning" : "";
  const cards = findings.map((finding, index) => {
    const verification = finding.verification || {};
    const evidence = finding.observed_evidence || {};
    const references = (finding.references || []).filter(item => /^https?:\/\//.test(String(item)));
    const hosts = (evidence.affected_hosts || []).map(host => badge(host)).join("") || '<span class="muted">No host identifier published</span>';
    return `<details class="privesc-finding" ${index === 0 ? "open" : ""}><summary><span><strong>${escapeHtml(finding.check_title || finding.id)}</strong><small>${escapeHtml(finding.technique || finding.category || "Privilege escalation")}</small></span><span>${badge(finding.severity || "info", severityKind(finding.severity))}${badge(finding.confidence || "unknown")}</span></summary><div class="privesc-finding-body"><section><h4>Exact verification command</h4><pre>${escapeHtml(verification.command || "No command supplied")}</pre><p>${escapeHtml(verification.procedure || "")}</p><p class="muted">Expected: ${escapeHtml(verification.expected_signal || "")}</p></section><section><h4>Observed evidence</h4><p>${escapeHtml(evidence.summary || "")}</p><dl><dt>Source check</dt><dd><code>${escapeHtml(evidence.source_script || "unknown")}</code></dd><dt>Section</dt><dd>${escapeHtml(evidence.section || "unknown")}</dd><dt>Affected hosts</dt><dd class="finding-hosts">${hosts}</dd></dl></section><section><h4>Remediation</h4><p>${escapeHtml(finding.remediation || "Not supplied")}</p>${references.length ? `<p>${references.map((item, refIndex) => `<a href="${escapeHtml(item)}" target="_blank" rel="noopener">Reference ${refIndex + 1} ↗</a>`).join(" · ")}</p>` : ""}</section></div></details>`;
  }).join("");
  return `<div class="privesc-results"><div class="panel-head"><div><p class="eyebrow">STRUCTURED PRIVILEGE-ESCALATION FINDINGS</p><h3>${findings.length} finding${findings.length === 1 ? "" : "s"}</h3></div>${badge(value.status || value.result?.status || "complete", "success")}</div>${cards}<details class="raw-result"><summary>Raw structured result</summary><pre>${escapeHtml(JSON.stringify(value, null, 2))}</pre></details></div>`;
}

function listRows(items, title, subtitle) {
  if (!items.length) return empty("Nothing to show yet.");
  return items.map(item => `<div class="list-row"><div><strong>${escapeHtml(title(item))}</strong><small>${escapeHtml(subtitle(item))}</small></div></div>`).join("");
}

function targetOptions(selected = "") {
  return `<option value="">No target selected</option>${state.targets.map(item => {
    const value = item.identifier || item.ip || item.name;
    const role = item.metadata?.role ? ` · ${item.metadata.role.replaceAll("_", " ")}` : "";
    return `<option value="${escapeHtml(value)}" ${value === selected ? "selected" : ""}>${escapeHtml(item.name || value)} · ${escapeHtml(value)}${escapeHtml(role)}</option>`;
  }).join("")}`;
}

const AUTH_CREDENTIAL_TYPES = ["password", "nthash", "aeskey", "ccache"];

function credentialOptions(selected = "", allowedTypes = AUTH_CREDENTIAL_TYPES) {
  const allowed = new Set(allowedTypes);
  const options = [];
  state.credentials.forEach(item => {
    const principal = item.domain ? `${item.domain}\\${item.username}` : item.username;
    const selectors = item.selectors?.length ? item.selectors : [{ type: "identity", value: item.account_ref }];
    selectors.filter(selector => (
      allowed.has(selector.type)
      || (selector.type === "identity" && (item.secret_types || []).some(type => allowed.has(type)))
    )).forEach(selector => options.push(
      `<option value="${escapeHtml(selector.value)}" ${selector.value === selected ? "selected" : ""}>${escapeHtml(item.name || principal)} · ${escapeHtml(principal)} · ${escapeHtml(selector.type)}</option>`,
    ));
  });
  return `<option value="">No credential selected</option>${options.join("")}`;
}

function credentialParamControls(params, inputs) {
  const selectors = params.filter(item => item.kind === "credential_selector");
  if (!selectors.length) return "";
  return `<fieldset class="form-fieldset"><legend>Additional credential bindings</legend>${selectors.map(item => {
    const name = item.name || item.id;
    return `<label>${escapeHtml(item.description || name)}<select data-capability-credential-param="${escapeHtml(name)}">${credentialOptions(String(inputs[name] || ""), item.credential_types || AUTH_CREDENTIAL_TYPES)}</select><small class="muted">${escapeHtml(item.rationale || "Resolved privately from the canonical credential store.")}</small></label>`;
  }).join("")}</fieldset>`;
}

function setConnection(online, text) {
  const node = $("#connection-state");
  node.className = `status-pill ${online ? "online" : "offline"}`;
  node.innerHTML = `<i></i>${escapeHtml(text)}`;
}

async function confirmAction(title, message) {
  const dialog = $("#confirm-dialog");
  $("#confirm-title").textContent = title;
  $("#confirm-message").textContent = message;
  dialog.showModal();
  return new Promise(resolve => dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), { once: true }));
}

function showView(name, updateHash = true) {
  if (!$( `[data-view-panel="${name}"]`)) name = "overview";
  state.view = name;
  $$(".nav-item").forEach(item => item.classList.toggle("active", item.dataset.view === name));
  $$(".view").forEach(item => item.classList.toggle("active", item.dataset.viewPanel === name));
  $("#view-title").textContent = name.charAt(0).toUpperCase() + name.slice(1);
  document.body.classList.remove("nav-open");
  window.scrollTo({ top: 0, left: 0, behavior: "auto" });
  // Browsers may restore a deep-link reload's previous position after
  // DOMContentLoaded.  Reassert the workspace origin on the next frame.
  window.requestAnimationFrame(() => window.scrollTo({ top: 0, left: 0, behavior: "auto" }));
  if (updateHash) history.replaceState(null, "", `#${name}`);
  loadView(name).catch(error => toast(error.message, "error"));
}

async function loadView(name) {
  const loaders = {
    overview: loadOverview, inventory: loadInventory, capabilities: loadCapabilities,
    validation: loadValidation, assessments: loadAssessments, findings: loadFindings,
    workflows: loadWorkflows, jobs: loadJobs, reports: loadReports,
    extensions: loadExtensions,
    terminal: async () => $("#terminal-input").focus({ preventScroll: true }),
  };
  await loaders[name]();
}

async function loadOverview() {
  const checks = [
    ["Core service", "/healthz"], ["Canonical store", "/readyz"],
    ["Capability registry", "/api/v1/registry/capabilities"],
    ["Validation engine", "/api/v1/validation/techniques"],
  ];
  const [overview, targets, jobs, registryJobs, health] = await Promise.all([
    api.get("/api/v1/overview"), api.get("/api/v1/targets"), api.get("/api/v1/jobs"),
    api.get("/api/v1/registry/jobs"),
    Promise.all(checks.map(async ([name, path]) => {
      try { await api.get(path); return { name, ok: true, path }; }
      catch (error) { return { name, ok: false, path, error: error.message }; }
    })),
  ]);
  state.targets = targets;
  const serviceJobs = Array.isArray(jobs) ? jobs : (jobs.jobs || []);
  state.jobs = [...serviceJobs, ...(registryJobs.jobs || [])];
  const metrics = [
    ["◎", overview.total_targets, "Targets"], ["⌁", overview.total_services, "Services"],
    ["⌘", overview.total_modules, "Modules"], ["△", overview.total_findings, "Findings"],
    ["◇", overview.total_credentials, "Credentials"], ["◷", overview.total_jobs, "Jobs"],
  ];
  $("#metric-grid").innerHTML = metrics.map(([icon, value, label]) => `<article class="metric"><div class="metric-icon">${icon}</div><strong>${escapeHtml(value)}</strong><span>${escapeHtml(label)}</span></article>`).join("");
  $("#overview-targets").innerHTML = listRows(targets.slice(-6).reverse(), item => item.name, item => `${item.ip} · ${item.status || item.type}`);
  $("#overview-jobs").innerHTML = listRows(state.jobs.slice(-6).reverse(), item => item.name || item.type || item.capability_id || item.technique || item.id, item => `${item.status || "unknown"} · ${item.id || ""}`);
  const entries = Object.entries(overview.services_by_type || {}).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...entries.map(item => item[1]));
  $("#service-bars").innerHTML = entries.length ? entries.slice(0, 10).map(([name, count]) => `<div class="bar-row"><span>${escapeHtml(name)}</span><div class="bar-track"><div class="bar-fill" style="width:${Math.round(count / max * 100)}%"></div></div><strong>${count}</strong></div>`).join("") : empty("No services discovered yet.");
  $("#surface-health").innerHTML = health.map(item => `<div class="health-row"><span>${escapeHtml(item.name)}<small class="muted"> · ${escapeHtml(item.path)}</small></span>${badge(item.ok ? "healthy" : "unavailable", item.ok ? "success" : "danger")}</div>`).join("");
  const allHealthy = health.every(item => item.ok);
  const system = $("#system-badge");
  system.className = `health-badge ${allHealthy ? "online" : "offline"}`;
  system.innerHTML = `<i></i><span>${allHealthy ? "All supported surfaces healthy" : "One or more surfaces unavailable"}</span>`;
  setConnection(true, `Connected · v${overview.version}`);
}

async function loadInventory() {
  const [targets, credentials, services, importers] = await Promise.all([
    api.get("/api/v1/targets"), api.get("/api/v1/credentials"),
    api.get("/api/v1/services"), api.get("/api/v1/importers"),
  ]);
  Object.assign(state, { targets, credentials, services, importers });
  renderTargets(); renderCredentials(); renderServices();
  $("#importer-list").innerHTML = listRows(importers.slice(0, 12), item => item.name, item => item.id);
}

function renderTargets() {
  const query = $("#target-search").value.trim().toLowerCase();
  const rows = state.targets.filter(item => JSON.stringify(item).toLowerCase().includes(query)).map(item => `<tr><td><strong>${escapeHtml(item.name)}</strong><br><small class="muted">${escapeHtml(item.description || "")}</small></td><td><code>${escapeHtml(item.ip)}</code></td><td>${badge(item.metadata?.role || item.type || "network")}</td><td>${escapeHtml(item.metadata?.domain || "—")}</td><td>${badge(item.status || "unverified", item.status === "verified" ? "success" : "")}</td><td><div class="row-actions"><button class="row-button" data-analyze-target="${escapeHtml(item.ip)}">Analyze</button><button class="row-button danger" data-delete-target="${escapeHtml(item.ip)}" data-label="${escapeHtml(item.name)}">Delete</button></div></td></tr>`);
  $("#targets-table").innerHTML = table(["Target", "Identifier", "Role", "Domain", "Status", ""], rows);
}

function renderCredentials() {
  const rows = state.credentials.map(item => `<tr><td><strong>${escapeHtml(item.name || item.username)}</strong><br><small class="muted">${escapeHtml(item.account_ref)}</small></td><td>${escapeHtml(item.domain ? `${item.domain}\\${item.username}` : item.username)}</td><td>${badge(item.scope || "unspecified")}</td><td>${(item.secret_types || []).map(kind => badge(kind, kind === "password" ? "success" : "warning")).join(" ")}</td><td><div class="row-actions"><button class="row-button danger" data-delete-credential="${escapeHtml(item.account_ref)}" data-label="${escapeHtml(item.name || item.username)}">Delete</button></div></td></tr>`);
  $("#credentials-table").innerHTML = table(["Credential", "Principal", "Scope", "Material", ""], rows);
}

function renderServices() {
  const query = $("#service-search").value.trim().toLowerCase();
  const rows = state.services.filter(item => JSON.stringify(item).toLowerCase().includes(query)).map(item => `<tr><td><code>${escapeHtml(item.target)}</code></td><td>${escapeHtml(item.service)}</td><td>${escapeHtml(item.port)}</td><td>${escapeHtml(item.version || "—")}</td><td>${escapeHtml(item.detected_at || "—")}</td></tr>`);
  $("#services-table").innerHTML = table(["Target", "Service", "Port", "Version", "Detected"], rows);
}

async function analyzeTarget(selector) {
  const result = await api.get(`/api/v1/targets/${encodeURIComponent(selector)}/analysis`);
  toast(`${result.target.name}: ${result.service_count} services, ${result.exploit_count} exploit findings`, "success");
}

async function loadCapabilities() {
  const inventory = await Promise.all([
    api.get("/api/v1/targets"), api.get("/api/v1/credentials"),
    api.get("/api/v1/registry/context"), api.get("/api/v1/registry/workspace"),
  ]);
  [state.targets, state.credentials, state.registryContext] = inventory;
  const restored = inventory[3];
  if (!state.capabilities.length) {
    const catalog = await api.get("/api/v1/registry/capabilities");
    state.capabilities = catalog.capabilities || [];
    state.surfaces = Array.isArray(catalog.surfaces)
      ? catalog.surfaces
      : Object.keys(catalog.surfaces || {});
    $("#capability-surface").innerHTML = `<option value="">All surfaces (${state.capabilities.length})</option>${state.surfaces.map(surface => `<option value="${escapeHtml(surface)}">${escapeHtml(surface)}</option>`).join("")}`;
  }
  renderCapabilities();
  if (restored.selected && state.capabilities.some(item => item.id === restored.selected)) {
    await selectCapability(restored.selected, null, restored);
  }
}

function renderCapabilities() {
  const query = $("#capability-search").value.trim().toLowerCase();
  const surface = $("#capability-surface").value;
  const filtered = state.capabilities.filter(item => (!surface || item.surface_kind === surface) && JSON.stringify(item).toLowerCase().includes(query));
  const visible = filtered.slice(0, 200);
  $("#capability-count").textContent = filtered.length > visible.length
    ? `${filtered.length} matches · showing first ${visible.length}; refine the search to see more`
    : `${filtered.length} match${filtered.length === 1 ? "" : "es"}`;
  $("#capability-list").innerHTML = visible.map(item => `<button class="catalog-item ${state.selectedCapability === item.id ? "active" : ""}" data-capability="${escapeHtml(item.id)}"><strong>${escapeHtml(item.name || item.id)}</strong><small>${escapeHtml(item.id)} · ${escapeHtml(item.surface_kind || item.category || "capability")}</small></button>`).join("") || empty("No matching capabilities.");
}

async function selectCapability(id, overrides = null, restored = null) {
  const workspace = restored || await api.get(`/api/v1/registry/workspace?id=${encodeURIComponent(id)}`);
  const draft = { ...(workspace.draft || {}) };
  if (overrides) Object.assign(draft, overrides);
  if (!draft.target) draft.target = state.registryContext.target || "";
  if (!draft.credential) draft.credential = state.registryContext.credential || "";
  const prepareBody = { id };
  for (const name of ["target", "credential"]) if (draft[name]) prepareBody[name] = draft[name];
  if (draft.config && Object.keys(draft.config).length) prepareBody.config = draft.config;
  if (draft.inputs && Object.keys(draft.inputs).length) prepareBody.inputs = draft.inputs;
  const [detail, schema] = await Promise.all([
    api.get(`/api/v1/registry/capability?id=${encodeURIComponent(id)}`),
    api.post("/api/v1/registry/prepare", prepareBody),
  ]);
  state.selectedCapability = id;
  renderCapabilities();
  const params = schema.params || detail.coarse_params || [];
  const metadata = detail.metadata || {};
  const defaultInputs = Object.fromEntries(params
    .filter(item => item.default !== null && item.default !== undefined && !item.secret)
    .map(item => [item.name || item.id, item.default]));
  const inputs = { ...defaultInputs, ...(draft.inputs || {}) };
  const config = draft.config || {};
  $("#capability-detail").classList.remove("empty-state");
  const posture = metadata.destructive ? badge("destructive", "danger")
    : metadata.mutating ? badge("mutating", "warning")
      : metadata.read_only === true ? badge("read-only", "success")
        : badge("posture unknown", "warning");
  const confirmation = metadata.destructive || metadata.mutating
    ? '<label><input name="confirm_destructive" type="checkbox" style="width:auto"> I authorize this mutating/destructive run</label>'
    : "";
  const restoredResult = workspace.last_result || { parameters: params };
  $("#capability-detail").innerHTML = `<p class="eyebrow">${escapeHtml(detail.surface_kind || "CAPABILITY")} · ${escapeHtml(detail.category || "uncategorized")}</p><h2>${escapeHtml(detail.name || detail.id)}</h2><p class="muted">${escapeHtml(detail.description || "No description supplied.")}</p><div class="button-row">${badge(detail.id)}${badge(detail.execution_mode || "foreground")}${posture}</div><form id="capability-run-form" class="form-panel"><label>Target / finding<select name="target">${targetOptions(draft.target || "")}</select></label><label>Credential<select name="credential">${credentialOptions(draft.credential || "")}</select></label>${credentialParamControls(params, inputs)}<label>Validation config overrides (JSON)<textarea class="json-editor" name="config" spellcheck="false" placeholder='Derived from the selected inventory records when possible'>${escapeHtml(Object.keys(config).length ? JSON.stringify(config, null, 2) : "")}</textarea></label><label>Inputs (JSON)<textarea class="json-editor" name="inputs" spellcheck="false">${escapeHtml(JSON.stringify(inputs, null, 2))}</textarea></label><label><input name="background" type="checkbox" style="width:auto" ${draft.background ? "checked" : ""}> Run as background job</label>${confirmation}<p class="muted">Draft selectors and non-secret parameters are saved to the canonical backend. Secret parameters and authorization confirmations are never persisted.</p><div class="button-row"><button type="button" id="prepare-capability" class="button secondary">Prepare</button><button type="submit" class="button">Run capability</button></div></form><div id="capability-result" class="capability-result">${renderCapabilityResult(restoredResult)}</div>`;
  const form = $("#capability-run-form");
  $$('[data-capability-credential-param]', form).forEach(select => select.addEventListener("change", () => {
    const editor = $('textarea[name="inputs"]', form);
    let value = {};
    try { value = JSON.parse(editor.value || "{}"); }
    catch { toast("inputs must be valid JSON before changing credential bindings", "error"); return; }
    const name = select.dataset.capabilityCredentialParam;
    if (select.value) value[name] = select.value;
    else delete value[name];
    editor.value = JSON.stringify(value, null, 2);
  }));
  form.addEventListener("input", scheduleCapabilityDraftSave);
  form.addEventListener("change", scheduleCapabilityDraftSave);
  await saveCapabilityDraft(form);
}

function capabilityBody(form) {
  const data = new FormData(form);
  const parse = name => {
    const value = String(data.get(name) || "").trim();
    if (!value) return undefined;
    try { return JSON.parse(value); } catch { throw new Error(`${name} must be valid JSON`); }
  };
  const body = { id: state.selectedCapability };
  for (const name of ["target", "credential"]) if (String(data.get(name) || "").trim()) body[name] = String(data.get(name)).trim();
  const config = parse("config"), inputs = parse("inputs");
  if (config) body.config = config;
  if (inputs) body.inputs = inputs;
  body.background = data.get("background") === "on";
  body.confirm_destructive = data.get("confirm_destructive") === "on";
  return body;
}

async function saveCapabilityDraft(form) {
  if (!form || !state.selectedCapability) return;
  const body = capabilityBody(form);
  const draft = {
    target: body.target || "", credential: body.credential || "",
    config: body.config || {}, inputs: body.inputs || {}, background: body.background,
  };
  await api.put("/api/v1/registry/workspace", { id: state.selectedCapability, draft });
}

function scheduleCapabilityDraftSave(event) {
  window.clearTimeout(capabilityDraftTimer);
  const form = event.currentTarget;
  capabilityDraftTimer = window.setTimeout(() => {
    saveCapabilityDraft(form).catch(error => toast(error.message, "error"));
  }, 250);
}

async function loadValidation() {
  const [techniques, ioc, targets, credentials, context, catalog] = await Promise.all([
    api.get("/api/v1/validation/techniques"), api.get("/api/v1/validation/ioc"),
    api.get("/api/v1/targets"), api.get("/api/v1/credentials"),
    api.get("/api/v1/registry/context"),
    api.get("/api/v1/registry/capabilities"),
  ]);
  const engineTechniques = techniques.techniques || [];
  const engineIds = new Set(engineTechniques.map(item => `validation/${item.technique}`));
  const registryOnly = (catalog.capabilities || []).filter(item => (
    item.id.startsWith("validation/") && !engineIds.has(item.id)
  )).map(item => ({
    technique: item.id.slice("validation/".length), implemented: true,
    target_param: "capability form", registry_only: true,
  }));
  state.techniques = [...engineTechniques, ...registryOnly]
    .sort((left, right) => left.technique.localeCompare(right.technique));
  Object.assign(state, { targets, credentials, registryContext: context });
  const metrics = [[ioc.selected, "Selected"], [ioc.registered, "Registered"], [ioc.recipe_verified, "Recipes verified"], [ioc.ioc_certified, "IOC certified"], [ioc.gate, "Gate"]];
  $("#ioc-grid").innerHTML = metrics.map(([value, label]) => `<article class="metric"><strong>${escapeHtml(value)}</strong><span>${escapeHtml(label)}</span></article>`).join("");
  $("#validation-target").innerHTML = targetOptions(context.target || "");
  $("#validation-credential").innerHTML = credentialOptions(context.credential || "");
  const selected = [context.target, context.credential].filter(Boolean).length;
  $("#validation-context-state").textContent = selected === 2 ? "Target + credential bound" : selected ? "Partially bound" : "Not selected";
  $("#validation-context-state").className = `badge ${selected === 2 ? "success" : selected ? "warning" : ""}`;
  renderTechniques();
}

function renderTechniques() {
  const query = $("#technique-search").value.trim().toLowerCase();
  const rows = state.techniques.filter(item => JSON.stringify(item).toLowerCase().includes(query)).map(item => `<tr><td><strong>${escapeHtml(item.technique)}</strong></td><td>${badge(item.implemented ? "implemented" : "planned", item.implemented ? "success" : "warning")}</td><td>${escapeHtml(item.target_param || "—")}</td><td><button class="row-button" data-open-validation-cap="validation/${escapeHtml(item.technique)}">Open capability</button></td></tr>`);
  $("#technique-table").innerHTML = table(["Technique", "Status", "Target parameter", ""], rows);
}

async function loadAssessments() {
  const items = await api.get("/api/v1/assessments");
  $("#assessment-list").innerHTML = listRows(items, item => item.name || item.id, item => `${item.id} · ${(item.targets || []).length} targets`);
}

async function loadFindings() {
  const items = await api.get("/api/v1/findings");
  const rows = items.map(item => {
    const detail = item.metadata?.presentation;
    const verification = detail?.verification || {};
    const evidence = detail?.observed_evidence || {};
    const verbose = detail ? `<details class="finding-detail"><summary>Technique and verification procedure</summary><div class="privesc-finding-body"><section><h4>${escapeHtml(detail.technique || "Privilege escalation")}</h4><pre>${escapeHtml(verification.command || "No command supplied")}</pre><p>${escapeHtml(verification.procedure || "")}</p><p class="muted">Expected: ${escapeHtml(verification.expected_signal || "")}</p></section><section><h4>Observed evidence</h4><p>${escapeHtml(evidence.summary || item.description || "")}</p><dl><dt>Source check</dt><dd><code>${escapeHtml(evidence.source_script || "unknown")}</code></dd><dt>Section</dt><dd>${escapeHtml(evidence.section || "unknown")}</dd></dl></section><section><h4>Remediation</h4><p>${escapeHtml(detail.remediation || item.remediation || "Not supplied")}</p></section></div></details>` : `<small class="muted">${escapeHtml(item.description || "")}</small>`;
    return `<tr><td><strong>${escapeHtml(item.title)}</strong><br><small class="muted">${escapeHtml(item.id)}</small>${verbose}</td><td>${badge(item.severity, ["critical","high"].includes(item.severity) ? "danger" : item.severity === "medium" ? "warning" : "")}</td><td>${escapeHtml(item.target)}</td><td>${badge(item.status || "draft")}</td></tr>`;
  });
  $("#findings-table").innerHTML = table(["Finding", "Severity", "Target", "Status"], rows);
}

async function loadWorkflows() {
  const [workflows, templates] = await Promise.all([api.get("/api/v1/workflows"), api.get("/api/v1/workflow-templates")]);
  $("#workflow-list").innerHTML = listRows(workflows, item => item.name || item.id, item => `${item.id} · ${(item.steps || []).length} steps`);
  $("#workflow-templates").innerHTML = listRows(templates, item => item.name, item => `${item.steps} steps · ${(item.tags || []).join(", ")}`);
}

async function loadJobs() {
  const [jobs, registry] = await Promise.all([api.get("/api/v1/jobs"), api.get("/api/v1/registry/jobs")]);
  const items = Array.isArray(jobs) ? jobs : (jobs.jobs || []);
  const rows = items.map(item => `<tr><td><code>${escapeHtml(item.id)}</code></td><td>${escapeHtml(item.name || item.type || "job")}</td><td>${badge(item.status || "unknown", item.status === "completed" ? "success" : ["failed","error"].includes(item.status) ? "danger" : "warning")}</td><td>${escapeHtml(item.created_at || item.started_at || "—")}</td></tr>`);
  $("#jobs-table").innerHTML = table(["Job", "Type", "Status", "Started"], rows);
  const registryItems = registry.jobs || [];
  $("#registry-jobs").innerHTML = registryItems.length ? registryItems.map(item => {
    const active = ["queued", "running", "awaiting_approval"].includes(item.status);
    const awaiting = item.status === "awaiting_approval";
    const kind = ["complete"].includes(item.status) ? "success"
      : ["failed", "cancelled"].includes(item.status) ? "danger" : "warning";
    const gate = item.pending_gate?.reason ? `<small>Approval required: ${escapeHtml(item.pending_gate.reason)}</small>` : "";
    const actions = `${awaiting ? `<button class="row-button" data-registry-decision="approve" data-job-id="${escapeHtml(item.id)}">Approve</button><button class="row-button danger" data-registry-decision="deny" data-job-id="${escapeHtml(item.id)}">Deny</button>` : ""}${active ? `<button class="row-button" data-registry-cancel data-job-id="${escapeHtml(item.id)}">Cancel</button>` : ""}`;
    const result = item.result ? `<details open><summary>Public result</summary>${renderCapabilityResult(item.result)}</details>` : "";
    return `<div class="job-card"><div class="job-card-head"><div><strong>${escapeHtml(item.capability_id || item.technique || item.id)}</strong><small>${escapeHtml(item.id)}</small>${gate}</div>${badge(item.status || "unknown", kind)}</div>${actions ? `<div class="button-row">${actions}</div>` : ""}${result}</div>`;
  }).join("") : empty("Nothing to show yet.");
}

async function loadReports() {
  const [report, graph] = await Promise.all([api.get("/api/v1/reports"), api.get("/api/v1/graph")]);
  const stats = report.statistics || {};
  $("#report-stats").innerHTML = `<div class="metric-grid compact"><article class="metric"><strong>${escapeHtml(stats.total || 0)}</strong><span>Total findings</span></article><article class="metric"><strong>${escapeHtml(stats.with_evidence || 0)}</strong><span>With evidence</span></article><article class="metric"><strong>${escapeHtml(stats.with_cvss || 0)}</strong><span>With CVSS</span></article></div>`;
  const graphStats = graph.statistics || {};
  $("#graph-summary").innerHTML = Object.entries(graphStats).map(([key, value]) => `<div class="health-row"><span>${escapeHtml(key.replaceAll("_", " "))}</span><strong>${escapeHtml(value)}</strong></div>`).join("") || empty("Graph is empty.");
}

function genericExtensions(items) {
  return listRows(items, item => item.name || item.id, item => item.description || item.category || item.status || "available");
}

async function loadExtensions() {
  const [plugins, integrations, importers] = await Promise.all([api.get("/api/v1/plugins"), api.get("/api/v1/integrations"), api.get("/api/v1/importers")]);
  $("#plugin-list").innerHTML = genericExtensions(Array.isArray(plugins) ? plugins : []);
  $("#integration-list").innerHTML = genericExtensions(integrations.available || integrations || []);
  $("#extension-importers").innerHTML = genericExtensions(importers);
}

async function runTerminal(command) {
  command = String(command || "").trim();
  if (!command) return;
  if (command === "clear") { $("#terminal-output").innerHTML = ""; return; }
  const output = $("#terminal-output");
  output.insertAdjacentHTML("beforeend", `<div class="terminal-line command">PS&gt; ${escapeHtml(command)}</div>`);
  try {
    const result = await api.post("/api/v1/console/command", { command, session_id: "browser" });
    output.insertAdjacentHTML("beforeend", `<div class="terminal-line">${escapeHtml(result.output)}</div>`);
  } catch (error) {
    output.insertAdjacentHTML("beforeend", `<div class="terminal-line error">${escapeHtml(error.message)}</div>`);
  }
  output.scrollTop = output.scrollHeight;
}

function formObject(form) {
  const result = {};
  new FormData(form).forEach((value, key) => { if (String(value).trim()) result[key] = String(value).trim(); });
  return result;
}

function activateInventoryTab(name) {
  $$('[data-inventory-tab]').forEach(item => item.classList.toggle("active", item.dataset.inventoryTab === name));
  $$('[data-inventory-panel]').forEach(item => item.classList.toggle("active", item.dataset.inventoryPanel === name));
}

function bindEvents() {
  $("#console-nav").addEventListener("click", event => { const button = event.target.closest("[data-view]"); if (button) showView(button.dataset.view); });
  $$('[data-jump]').forEach(button => button.addEventListener("click", () => showView(button.dataset.jump)));
  $("#menu-toggle").addEventListener("click", () => document.body.classList.toggle("nav-open"));
  $("#refresh-view").addEventListener("click", () => loadView(state.view).then(() => toast("View refreshed", "success")).catch(error => toast(error.message, "error")));
  $("#save-token").addEventListener("click", () => { const token = $("#api-token").value.trim(); token ? localStorage.setItem("purplesploit_api_token", token) : localStorage.removeItem("purplesploit_api_token"); toast(token ? "API token saved in this browser" : "API token removed", "success"); loadView(state.view); });
  $$("[data-inventory-tab]").forEach(button => button.addEventListener("click", () => activateInventoryTab(button.dataset.inventoryTab)));
  $("#target-search").addEventListener("input", renderTargets);
  $("#service-search").addEventListener("input", renderServices);
  $("#capability-search").addEventListener("input", renderCapabilities);
  $("#capability-surface").addEventListener("change", renderCapabilities);
  $("#technique-search").addEventListener("input", renderTechniques);
  $("#validation-refresh").addEventListener("click", () => loadValidation().then(() => toast("Readiness refreshed", "success")));
  $("#validation-context-form").addEventListener("submit", async event => {
    event.preventDefault();
    const value = formObject(event.currentTarget);
    try {
      state.registryContext = await api.put("/api/v1/registry/context", {
        target: value.target || "", credential: value.credential || "",
      });
      await loadValidation();
      toast("Shared validation context saved", "success");
    } catch (error) { toast(error.message, "error"); }
  });
  $("#validation-manage-credentials").addEventListener("click", async () => {
    showView("inventory");
    await loadInventory();
    activateInventoryTab("credentials");
  });

  $("#target-form").addEventListener("submit", async event => { event.preventDefault(); const form = event.currentTarget; try { await api.post("/api/v1/targets", formObject(form)); form.reset(); await loadInventory(); toast("Target added", "success"); } catch (error) { toast(error.message, "error"); } });
  $("#credential-form").addEventListener("submit", async event => { event.preventDefault(); const form = event.currentTarget; const value = formObject(form); if (value.scope === "") delete value.scope; try { await api.post("/api/v1/credentials", value); form.reset(); await loadInventory(); toast("Credential stored", "success"); } catch (error) { toast(error.message, "error"); } });
  $("#assessment-form").addEventListener("submit", async event => { event.preventDefault(); const form = event.currentTarget; const value = formObject(form); value.targets = String(value.targets || "").split(/\n+/).map(item => item.trim()).filter(Boolean); try { await api.post("/api/v1/assessments", value); form.reset(); await loadAssessments(); toast("Assessment created", "success"); } catch (error) { toast(error.message, "error"); } });
  $("#finding-form").addEventListener("submit", async event => { event.preventDefault(); const form = event.currentTarget; try { await api.post("/api/v1/findings", formObject(form)); form.reset(); await loadFindings(); toast("Finding created", "success"); } catch (error) { toast(error.message, "error"); } });
  $("#nmap-import-form").addEventListener("submit", async event => { event.preventDefault(); const form = event.currentTarget; const file = $("#nmap-file").files[0]; if (!file) return; const data = new FormData(); data.append("file", file); try { const result = await api.post("/api/v1/imports/nmap", data); form.reset(); await loadInventory(); toast(`Imported ${result.hosts_discovered} hosts`, "success"); } catch (error) { toast(error.message, "error"); } });
  $("#terminal-form").addEventListener("submit", async event => { event.preventDefault(); const input = $("#terminal-input"); const command = input.value; input.value = ""; await runTerminal(command); input.focus(); });
  $$("[data-command]").forEach(button => button.addEventListener("click", () => runTerminal(button.dataset.command)));

  document.addEventListener("click", async event => {
    const capability = event.target.closest("[data-capability]");
    if (capability) { try { await selectCapability(capability.dataset.capability); } catch (error) { toast(error.message, "error"); } return; }
    const validation = event.target.closest("[data-open-validation-cap]");
    if (validation) { const context = { target: $("#validation-target").value, credential: $("#validation-credential").value }; showView("capabilities"); await loadCapabilities(); const id = validation.dataset.openValidationCap; if (state.capabilities.some(item => item.id === id)) await selectCapability(id, context); else { $("#capability-search").value = id.split("/").pop(); renderCapabilities(); } return; }
    const analyze = event.target.closest("[data-analyze-target]");
    if (analyze) { try { await analyzeTarget(analyze.dataset.analyzeTarget); } catch (error) { toast(error.message, "error"); } return; }
    const target = event.target.closest("[data-delete-target]");
    if (target && await confirmAction("Delete target", `Remove ${target.dataset.label} from the shared inventory?`)) { try { await api.delete(`/api/v1/targets/${encodeURIComponent(target.dataset.deleteTarget)}`); await loadInventory(); toast("Target deleted", "success"); } catch (error) { toast(error.message, "error"); } return; }
    const credential = event.target.closest("[data-delete-credential]");
    if (credential && await confirmAction("Delete credential", `Remove ${credential.dataset.label} and its stored secret material?`)) { try { await api.delete(`/api/v1/credentials/${encodeURIComponent(credential.dataset.deleteCredential)}`); await loadInventory(); toast("Credential deleted", "success"); } catch (error) { toast(error.message, "error"); } return; }
    const decision = event.target.closest("[data-registry-decision]");
    if (decision) { try { await api.post(`/api/v1/registry/jobs/${encodeURIComponent(decision.dataset.jobId)}/approve`, { approve: decision.dataset.registryDecision === "approve" }); await loadJobs(); toast(decision.dataset.registryDecision === "approve" ? "Registry job approved" : "Registry job denied", "success"); } catch (error) { toast(error.message, "error"); } return; }
    const cancel = event.target.closest("[data-registry-cancel]");
    if (cancel) { try { await api.post(`/api/v1/registry/jobs/${encodeURIComponent(cancel.dataset.jobId)}/cancel`); await loadJobs(); toast("Registry job cancellation requested", "success"); } catch (error) { toast(error.message, "error"); } return; }
    if (event.target.id === "prepare-capability") { try { const form = $("#capability-run-form"); await saveCapabilityDraft(form); const body = capabilityBody(form); const result = await api.post("/api/v1/registry/prepare", body); $("#capability-result").innerHTML = renderCapabilityResult(result); } catch (error) { toast(error.message, "error"); } }
    const report = event.target.closest(".report-generate");
    if (report) {
      const reportButtons = $$(".report-generate");
      if (reportButtons.some(button => button.disabled)) return;
      reportButtons.forEach(button => { button.disabled = true; });
      $("#report-result").innerHTML = `<div class="health-row"><span>Generating ${escapeHtml(report.dataset.format.toUpperCase())}…</span></div>`;
      try {
        const result = await api.post("/api/v1/reports", { format: report.dataset.format });
        $("#report-result").innerHTML = `<div class="health-row"><span>Generated ${escapeHtml(result.format)}</span><code>${escapeHtml(result.path)}</code></div>`;
        toast("Report generated", "success");
      } catch (error) { toast(error.message, "error"); }
      finally { reportButtons.forEach(button => { button.disabled = false; }); }
    }
  });

  document.addEventListener("submit", async event => {
    if (event.target.id !== "capability-run-form") return;
    event.preventDefault();
    try { await saveCapabilityDraft(event.target); const body = capabilityBody(event.target); const result = await api.post("/api/v1/registry/run", body); $("#capability-result").innerHTML = renderCapabilityResult(result); toast(body.background ? "Capability job submitted" : "Capability run completed", "success"); }
    catch (error) { toast(error.message, "error"); }
  });
}

async function start() {
  bindEvents();
  $("#api-token").value = localStorage.getItem("purplesploit_api_token") || "";
  setConnection(true, "Connected · v8.2.0");
  const initial = location.hash.replace("#", "") || "overview";
  try { showView(initial, false); }
  catch (error) { setConnection(false, "Disconnected"); toast(error.message, "error"); }
}

window.addEventListener("unhandledrejection", event => {
  setConnection(false, "Request failed");
  toast(event.reason?.message || "Unexpected request failure", "error");
});
document.addEventListener("DOMContentLoaded", start);
