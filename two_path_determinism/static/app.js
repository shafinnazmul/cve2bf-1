/**
 * cve2bf single-page frontend controller.
 *
 * One page, four client-side views (KG Explorer, Candidate Slots, LLM Slot
 * Filling, Chains and Identicality), hash-routed, rendered in the v2 design
 * system. Every data interaction calls the anchor application's existing
 * JSON endpoints unchanged; this file is pure view code.
 *
 * Server-injected globals (substituted by the view layer before serving):
 *   RUN_MODE        'ADMIN' or 'USER' presentation gating
 *   LLM_MODEL_NAME  the configured model identifier
 *   INITIAL_ROUTE   the view to open when no location hash is present
 */

"use strict";

const IS_ADMIN = RUN_MODE !== "USER";
const adm = (h) => (IS_ADMIN ? h : "");

// --- Shared helpers ---------------------------------------------------

const el = (id) => document.getElementById(id);

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"]/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function icons() { if (window.lucide) lucide.createIcons(); }

/** Global status indicator (header), v2 semantics. */
function setStatus(message, kind = "idle") {
  const st = el("status");
  st.className = `status-indicator ${kind}`;
  let iconName = "info";
  if (kind === "running") iconName = "loader";
  if (kind === "success") iconName = "check-circle";
  if (kind === "warning") iconName = "alert-triangle";
  if (kind === "error") iconName = "x-circle";
  st.innerHTML = `<i data-lucide="${iconName}" class="alert-icon"></i> <span>${esc(message)}</span>`;
  icons();
}

/** Stage dot on the sidebar: pending | ok | warn | err. */
function setDot(route, state) {
  const d = el("dot-" + route);
  if (d) d.className = "step-status-dot " + state;
}

/** Horizontal metric bars (agreement-style, 0 to 1). */
function barRows(obj, fmt = (v) => v.toFixed(3)) {
  return Object.entries(obj).map(([k, v]) => {
    const cls = v >= 0.8 ? "good" : v >= 0.5 ? "warn" : "bad";
    return `<div class="bar-row"><span class="text-sm">${esc(k)}</span>
      <div class="bar-track"><div class="bar-fill ${cls}" style="width:${Math.max(0, Math.min(1, v)) * 100}%"></div></div>
      <span class="text-sm text-muted">${fmt(v)}</span></div>`;
  }).join("");
}

/** Ten-bin histogram of values in [0, 1]. */
function histogram(vals) {
  const bins = 10, c = new Array(bins).fill(0);
  vals.forEach((v) => c[Math.min(bins - 1, Math.floor(v * bins))]++);
  const mx = Math.max(1, ...c);
  return `<div class="hist-wrap">` + c.map((n, i) =>
    `<div class="hist-col"><div class="hist-bar" style="height:${(n / mx) * 100}%"></div>
     <span class="hist-lbl">${(i / bins).toFixed(1)}</span></div>`).join("") + `</div>`;
}

/* While a button's work is awaiting a
   response from another entity (the model, the backend), that button stays
   functionally and visually disabled. guardClick wraps a button's click
   handler so the disable/enable pair is enforced centrally and cannot be
   forgotten in a handler; the shared stylesheet already renders disabled
   buttons dimmed (button:disabled { opacity: .5; cursor: wait }). Handlers
   that additionally manage their own .disabled remain correct: the guard's
   finally clause runs last and restores the enabled state. */
function guardClick(id, fn) {
  el(id).addEventListener("click", async (ev) => {
    const btn = el(id);
    if (btn.disabled) return;
    btn.disabled = true;
    try { await fn(ev); } finally { btn.disabled = false; }
  });
}

async function getJson(url) {
  const r = await fetch(url);
  const j = await r.json();
  if (!r.ok) throw new Error(j.detail || r.statusText);
  return j;
}

async function postJson(url, body) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const j = await r.json();
  if (!r.ok) throw new Error(j.detail || r.statusText);
  return j;
}

// --- Router ------------------------------------------------------------

const ROUTES = ["explorer", "slots", "fill", "chains"];
const ROUTE_ACTION_LABEL = {
  explorer: "Render chain",
  slots: "Generate form",
  fill: "Fill with model",
  chains: "Generate chain",
};
let activeRoute = null;

function currentHashRoute() {
  const m = (location.hash || "").match(/^#\/?([a-z]+)/);
  return m && ROUTES.includes(m[1]) ? m[1] : null;
}

function navigate(route) {
  if (!ROUTES.includes(route)) route = "explorer";
  if (("#/" + route) !== location.hash) location.hash = "#/" + route;
  applyRoute(route);
}

function applyRoute(route) {
  activeRoute = route;
  ROUTES.forEach((r) => {
    const p = el("panel-" + r);
    if (p) p.classList.toggle("active", r === route);
  });
  document.querySelectorAll(".step-item[data-route]").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-route") === route);
  });
  el("analyze-btn-label").textContent = ROUTE_ACTION_LABEL[route] || "Run";
  VIEW_INIT[route] && VIEW_INIT[route]();
  icons();
}

/** The header search runs the active view's primary action on the CVE. */
function headerAction() {
  const cve = el("cve-input").value.trim();
  if (!cve) { setStatus("Enter a CVE identifier first", "warning"); return; }
  if (activeRoute === "slots") { el("slots-cve-in").value = cve; slotsGenerate(); }
  else if (activeRoute === "fill") { el("fill-one-cve").value = cve; fillTab("one"); fillOne(); }
  else if (activeRoute === "chains") { el("chains-gen-cve").value = cve; chainsTab("browse"); chainsGenNow(); }
  else { explorerSelect(cve.toUpperCase()); }
}

// --- Sub-tab plumbing ---------------------------------------------------

function bindSubtabs(navId, prefix, onShow) {
  document.querySelectorAll(`#${navId} button`).forEach((b) => {
    b.addEventListener("click", () => showSubtab(navId, prefix, b.getAttribute("data-tab"), onShow));
  });
}

function showSubtab(navId, prefix, name, onShow) {
  document.querySelectorAll(`#${navId} button`).forEach((b) =>
    b.classList.toggle("active", b.getAttribute("data-tab") === name));
  document.querySelectorAll(`[id^="${prefix}-pane-"]`).forEach((p) =>
    p.classList.toggle("hidden", p.id !== `${prefix}-pane-${name}`));
  onShow && onShow(name);
}

// =========================================================================
// VIEW: KG EXPLORER  (ported from the anchor explorer page)
// =========================================================================

let explorerLoaded = false;
let currentCve = null;

async function explorerInit() {
  if (explorerLoaded) return;
  explorerLoaded = true;
  try {
    const d = await getJson("/cves");
    el("explorer-list").innerHTML = d.cves.map((c) =>
      `<div class="cve-list-item" id="cve-${esc(c.cve)}" data-cve="${esc(c.cve)}">${esc(c.cve)}
       <div class="prov">${esc(c.chain_provenance)} | ${esc(c.weaknesses)} weakness(es)</div></div>`).join("");
    document.querySelectorAll("#explorer-list .cve-list-item").forEach((n) =>
      n.addEventListener("click", () => explorerSelect(n.getAttribute("data-cve"))));
    setDot("explorer", "ok");
  } catch (e) {
    el("explorer-list").innerHTML = `<span class="err-block">${esc(String(e))}</span>`;
    setDot("explorer", "err");
  }
}

function explorerSetSel(id) {
  el("btn-ref").classList.toggle("active", id === "btn-ref");
  el("btn-gen").classList.toggle("active", id === "btn-gen");
}

function explorerSelect(cve) {
  navigate("explorer");
  currentCve = cve;
  document.querySelectorAll("#explorer-list .cve-list-item").forEach((e) => e.classList.remove("active"));
  const li = el("cve-" + cve);
  if (li) li.classList.add("active");
  el("explorer-title").textContent = cve;
  el("explorer-actions").classList.remove("hidden");
  explorerReference();
}

/** Shared figure builder: identical chain markup for reference and model views. */
function chainFigureHtml(c) {
  let h = "";
  (c.weaknesses || []).forEach((w, i) => {
    const kindTxt = w.cause_kind ? (w.cause_kind.charAt(0).toUpperCase() + w.cause_kind.slice(1)) : "";
    const causeSub = [kindTxt, w.cause_location].filter(Boolean).join(" - ");
    const opSub = w.operation_operand ? ("operand: " + w.operation_operand) : "";
    const fin = w.is_final;
    h += `<div class="wk">
      <div class="box cause"><b>cause &middot; BF class ${esc(w.class)}</b>${esc(w.cause)}
        ${causeSub ? `<span class="text-sm text-muted">${esc(causeSub)}</span>` : ""}</div>
      <div class="arrow">&rarr;</div>
      <div class="box op"><b>operation</b>${esc(w.operation)}
        ${opSub ? `<span class="text-sm text-muted">${esc(opSub)}</span>` : ""}</div>
      <div class="arrow">&rarr;</div>
      <div class="box ${fin ? "fin" : "con"}"><b>${fin ? "final error" : "consequence"}</b>${esc(w.consequence)}
        <span class="text-sm text-muted">${fin ? "Final Error" : "Error - propagates"}</span></div>
    </div>`;
    if (i < c.weaknesses.length - 1) {
      const nxt = c.weaknesses[i + 1];
      h += `<div class="propagate-note">&darr; ${esc(w.consequence)} &rarr; ${esc(nxt.cause)}</div>`;
    }
  });
  if (c.failures && c.failures.length) {
    const f = c.failures.map((x) => x.class).join(" / ");
    const props = c.failures.map((x) => x.property_lost).filter(Boolean).join("; ");
    h += `<div class="failure-card mt-12" style="max-width:420px">
      <div class="failure-card-header"><h4>Failure: ${esc(f)}</h4>
        <span class="failure-class-tag">security violation</span></div>
      ${props ? `<div class="weakness-card-body"><span class="text-sm text-muted">${esc(props)}</span></div>` : ""}
    </div>`;
  }
  h += `<div class="tag-container mt-12">
    <span class="tag" style="background:#faebe6;border-color:#c8968c;color:#7a4238">Cause (Bug or Fault)</span>
    <span class="tag" style="background:#ebebff;border-color:#9696fa;color:#3a3a9a">Operation (BF class)</span>
    <span class="tag" style="background:#fcf3dc;border-color:#d2b48c;color:#9a5a10">Consequence (propagates)</span>
    <span class="tag" style="background:#ffe6e6;border-color:#c86464;color:#a83232">Final Error (exploit entry)</span>
    <span class="tag">Failure (security violation)</span>
  </div>`;
  return h;
}

function explorerRender(bannerHtml, c) {
  el("explorer-fig").innerHTML = bannerHtml + chainFigureHtml(c);
  icons();
}

async function explorerReference() {
  if (!currentCve) return;
  explorerSetSel("btn-ref");
  setStatus("Replaying reference chain for " + currentCve, "running");
  try {
    const c = await getJson("/chain/" + currentCve);
    el("explorer-meta").textContent = "BF Chain: " + c.chain_provenance + " \u00b7 order: " + c.chain_order;
    const banner = `<div class="info-alert"><i data-lucide="badge-check" class="alert-icon"></i>
      <span><b>NIST-verified reference chain</b> (replayed from graph). Published mapping, not a model proposal.</span></div>`;
    explorerRender(banner, c);
    setStatus("Reference chain rendered", "success");
  } catch (e) {
    el("explorer-fig").innerHTML = `<div class="err-block">${esc(String(e))}</div>`;
    setStatus("Reference replay failed", "error");
  }
}

async function explorerModel() {
  if (!currentCve) return;
  explorerSetSel("btn-gen");
  el("explorer-fig").innerHTML = `<p class="text-muted" style="padding:32px 8px">Calling model for ${esc(currentCve)} ...</p>`;
  setStatus("Model is generating a chain for " + currentCve, "running");
  let c;
  try {
    c = await postJson("/generate", { cve: currentCve });
  } catch (e) {
    el("explorer-fig").innerHTML = `<div class="info-alert"><i data-lucide="x-circle" class="alert-icon"></i>
      <span>Request failed: ${esc(String(e))}</span></div>`;
    setStatus("Model call failed", "error");
    icons();
    return;
  }
  el("explorer-meta").textContent = (c._source || "") + " \u00b7 order: " + (c.chain_order || "");
  const banner = `<div class="info-alert"><i data-lucide="sparkles" class="alert-icon"></i>
    <span><b>Model-generated</b> (${esc(LLM_MODEL_NAME)}). Proposal pending SME review, not a verified mapping.</span></div>`;
  if (c.error_reason) {
    el("explorer-fig").innerHTML = banner +
      `<p class="bad-text mt-8">REJECTED before gate: ${esc(c.error_reason)} (${esc(c.error_detail || "")})</p>`;
    setStatus("Model output rejected before the gate", "warning");
    icons();
    return;
  }
  const ok = c.accepted;
  let s = banner;
  s += `<p class="${ok ? "ok-text" : "bad-text"} mt-8">${ok ? "ACCEPTED" : "REJECTED"}
        (verifier conforms: ${esc(c.verify_conforms)}, SHACL conforms: ${esc(c.shacl_conforms)})</p>`;
  const vios = (c.verify_violations || []).filter((v) => v.severity === "error" || v.severity === "warning");
  if (vios.length) {
    s += `<div class="violist"><b>Verifier notes:</b><ul>` + vios.map((v) =>
      `<li class="vio ${esc(v.severity)}">[T${esc(v.tier)} ${esc(v.severity)}] ${esc(v.location)}: ${esc(v.message)}</li>`).join("") + `</ul></div>`;
  }
  if (c.coerce_notes && c.coerce_notes.length) {
    s += `<div class="violist"><b>Coercion notes (model output the vocabulary did not recognize):</b><ul>` +
      c.coerce_notes.map((n) => `<li class="vio warning">${esc(n)}</li>`).join("") + `</ul></div>`;
  }
  explorerRender(s, c);
  setStatus(ok ? "Model chain accepted" : "Model chain rejected", ok ? "success" : "warning");
}

// =========================================================================
// VIEW: CANDIDATE SLOTS  (ported from /slots/ui)
// =========================================================================

let slotsLoaded = false;
let slotsPreOffset = 0;

function slotsInit() {
  if (slotsLoaded) return;
  slotsLoaded = true;
  bindSubtabs("slots-tabs", "slots", (name) => {
    if (name === "pre") slotsLoadPre(slotsPreOffset);
    if (name === "done") slotsLoadDone();
  });
  guardClick("slots-gen-btn", () => slotsGenerate());
  el("slots-stratum-filter").addEventListener("change", () => slotsLoadPre(0));
  guardClick("slots-prev", () => slotsLoadPre(slotsPreOffset - 100));
  guardClick("slots-next", () => slotsLoadPre(slotsPreOffset + 100));
}

function slotsTab(name) { showSubtab("slots-tabs", "slots", name); }

async function slotsGenerate(cveArg) {
  navigate("slots");
  const cve = (cveArg || el("slots-cve-in").value).trim();
  const btn = el("slots-gen-btn"), st = el("slots-gen-status");
  el("slots-gen-error").textContent = "";
  if (!cve) return;
  btn.disabled = true;
  st.textContent = "generating for " + cve + " ...";
  setStatus("Generating candidate-slots form for " + cve, "running");
  try {
    const j = await postJson("/slots/generate", { cve });
    st.textContent = "done";
    slotsRenderDoc(j);
    slotsTab("gen");
    setDot("slots", "ok");
    setStatus("Candidate-slots form generated", "success");
  } catch (e) {
    st.textContent = "";
    el("slots-gen-error").textContent = String(e);
    setDot("slots", "err");
    setStatus("Slot generation failed", "error");
  }
  btn.disabled = false;
}

function slotsRenderDoc(d) {
  const md = d.metadata, rows = d.slots.map((s) => `
    <tr><td>${esc(s.id)}</td>
        <td class="slotname">${esc(s.name)}<div class="text-sm text-muted">${esc(s.level)}</div></td>
        <td><span class="tag cls ${esc(s.classification)}">${esc(s.classification)}</span></td>
        <td>${esc(s.value)}<div class="text-sm text-muted">${esc(s.value_status)}</div></td>
        <td><div class="domain-cell">${esc(JSON.stringify(s.value_domain_from_taxonomy))}</div></td>
    </tr>`).join("");
  el("slots-doc-view").innerHTML = `
  <div class="glass-panel flex-col gap-12">
    <div class="flex-row justify-between align-center" style="flex-wrap:wrap;gap:8px">
      <div class="flex-row align-center gap-8">
        <h3>${esc(d.cve)}</h3>
        <span class="tag cls ${d.stratum.stratum.startsWith("S4") ? "FREE-TEXT" : "DERIVED"}">stratum ${esc(d.stratum.stratum)}</span>
        <span class="pill">${esc(d.stratum.stratum_reason)}</span>
      </div>
      <a class="ghost-btn" href="/slots/cve/${esc(d.cve)}/download">download JSON</a>
    </div>
    <p>${esc(md.title || "")}</p>
    <p class="text-sm text-muted">${esc(md.description).slice(0, 600)}</p>
    <p class="text-sm text-muted">published ${esc(md.date_published)} \u00b7
       CWEs: ${esc(md.cwes.join(", ") || "none in record")} (${esc(md.cwe_source || "none")}) \u00b7
       ${md.references.length} references
       ${adm(`\u00b7 record sha256 ${esc((d.provenance.record_sha256 || "").slice(0, 16))}\u2026`)}</p>
    <div class="data-table-wrap tall">
      <table class="data"><thead><tr><th>id</th><th>slot</th><th>class</th><th>value</th>
        <th>value domain</th></tr></thead><tbody>${rows}</tbody></table>
    </div>
  </div>`;
  icons();
}

async function slotsLoadPre(offset) {
  slotsPreOffset = Math.max(0, offset);
  const s = el("slots-stratum-filter").value;
  const j = await getJson(`/slots/preselected?offset=${slotsPreOffset}&limit=100&stratum=${s}`);
  el("slots-pre-summary").textContent = `${j.total} CVEs \u00b7 ${j.generated_count} generated`;
  el("slots-pre-page").textContent =
    `showing ${j.offset + 1} to ${Math.min(j.offset + 100, j.total)} of ${j.total}`;
  document.querySelector("#slots-pre-table tbody").innerHTML = j.rows.map((r, i) => `
    <tr><td>${j.offset + i + 1}</td>
        <td>${esc(r.cve_id)}</td><td>${esc(r.stratum)}</td>
        <td>${esc(r.stratum_rank)}</td><td>${esc(r.year)}</td>
        <td>${esc(r.primary_cwe || "")}</td>
        <td>${r.generated ? '<span class="ok-text">generated</span>' : '<span class="text-muted">pending</span>'}</td>
        <td>${r.generated
          ? `<a href="#" data-view="${esc(r.cve_id)}">view</a>`
          : `<a href="#" data-gen="${esc(r.cve_id)}">generate</a>`}</td>
    </tr>`).join("");
  document.querySelectorAll("#slots-pre-table a[data-view]").forEach((a) =>
    a.addEventListener("click", (ev) => { ev.preventDefault(); slotsViewDoc(a.getAttribute("data-view")); }));
  document.querySelectorAll("#slots-pre-table a[data-gen]").forEach((a) =>
    a.addEventListener("click", (ev) => { ev.preventDefault(); slotsGenerate(a.getAttribute("data-gen")); }));
}

async function slotsViewDoc(cve) {
  const r = await fetch("/slots/cve/" + cve);
  if (r.ok) { slotsRenderDoc(await r.json()); slotsTab("gen"); }
}

async function slotsLoadDone() {
  const j = await getJson("/slots/generated");
  el("slots-done-count").textContent = j.count + " documents";
  document.querySelector("#slots-done-table tbody").innerHTML = j.rows.map((r) => `
    <tr><td><a href="#" data-view="${esc(r.cve)}">${esc(r.cve)}</a></td>
        <td>${esc(r.stratum)}</td><td>${esc(r.primary_cwe || "")}</td>
        <td>${adm(esc(r.generated_at))}</td>
        <td class="text-muted">${adm(esc((r.content_sha256 || "").slice(0, 16)) + "\u2026")}</td>
        <td><a href="/slots/cve/${esc(r.cve)}/download">download</a></td>
    </tr>`).join("");
  document.querySelectorAll("#slots-done-table a[data-view]").forEach((a) =>
    a.addEventListener("click", (ev) => { ev.preventDefault(); slotsViewDoc(a.getAttribute("data-view")); }));
}

// =========================================================================
// VIEW: LLM SLOT FILLING  (ported from /fill/ui)
// =========================================================================

let fillLoaded = false;

function fillInit() {
  if (fillLoaded) return;
  fillLoaded = true;
  bindSubtabs("fill-tabs", "fill", (name) => {
    if (name === "runs") fillLoadRuns();
    if (name === "det") fillLoadDet();
  });
  guardClick("fill-one-btn", () => fillOne());
  guardClick("fill-batch-btn", () => fillBatch());
}

function fillTab(name) { showSubtab("fill-tabs", "fill", name, (n) => {
  if (n === "runs") fillLoadRuns();
  if (n === "det") fillLoadDet();
}); }

async function fillOne(cveArg) {
  const cve = (cveArg || el("fill-one-cve").value).trim();
  const btn = el("fill-one-btn"), st = el("fill-one-status");
  el("fill-one-error").textContent = "";
  if (!cve) return;
  btn.disabled = true;
  st.textContent = "model is filling " + cve + " ...";
  setStatus("Model is filling the form for " + cve, "running");
  try {
    const j = await postJson("/fill/generate", { cve });
    st.textContent = "done: " + (IS_ADMIN ? j.fill.run_id : "run stored");
    fillRenderRun(j);
    fillTab("one");
    setDot("fill", "ok");
    setStatus("Fill run stored", "success");
  } catch (e) {
    st.textContent = "";
    el("fill-one-error").textContent = String(e);
    setDot("fill", "err");
    setStatus("Slot filling failed", "error");
  }
  btn.disabled = false;
}

async function fillBatch() {
  const lines = el("fill-batch-cves").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const btn = el("fill-batch-btn"), st = el("fill-batch-status");
  el("fill-batch-error").textContent = "";
  if (!lines.length) return;
  btn.disabled = true;
  st.textContent = `filling ${lines.length} CVEs ...`;
  setStatus(`Filling a batch of ${lines.length} CVEs`, "running");
  try {
    const j = await postJson("/fill/batch", { cves: lines });
    st.textContent = `${j.ok} ok, ${j.failed} failed`;
    el("fill-batch-result").innerHTML =
      `<div class="data-table-wrap mid"><table class="data"><thead><tr><th>CVE</th><th>status</th><th>run / error</th></tr></thead><tbody>` +
      j.results.map((x) => `<tr><td>${esc(x.cve)}</td>
        <td class="${x.status === "ok" ? "ok-text" : "bad-text"}">${esc(x.status)}</td>
        <td>${x.status === "ok"
          ? `<a href="#" data-run="${esc(x.run_id)}">${IS_ADMIN ? esc(x.run_id) : "view run"}</a>`
          : esc(x.error)}</td></tr>`).join("") + "</tbody></table></div>";
    document.querySelectorAll("#fill-batch-result a[data-run]").forEach((a) =>
      a.addEventListener("click", (ev) => { ev.preventDefault(); fillViewRun(a.getAttribute("data-run")); }));
    setStatus(`Batch finished: ${j.ok} ok, ${j.failed} failed`, j.failed ? "warning" : "success");
  } catch (e) {
    st.textContent = "";
    el("fill-batch-error").textContent = String(e);
    setStatus("Batch fill failed", "error");
  }
  btn.disabled = false;
}

function fillRenderRun(d) {
  const f = d.fill, rows = d.slots.map((s) => `
    <tr><td>${esc(s.id)}</td><td>${esc(s.name)}<div class="text-sm text-muted">${esc(s.classification)}</div></td>
        <td class="val">${esc(typeof s.value === "string" ? s.value : JSON.stringify(s.value, null, 1))}</td>
        <td>${esc(s.value_status || "")}${s.domain_check
          ? `<div class="${s.domain_check === "pass" ? "ok-text" : "bad-text"}">${esc(s.domain_check)}</div>` : ""}</td>
    </tr>`).join("");
  const fails = Object.entries(f.domain_checks).filter(([, v]) => v !== "pass");
  el("fill-run-view").innerHTML = `
  <div class="glass-panel flex-col gap-12">
    <div class="flex-row justify-between align-center" style="flex-wrap:wrap;gap:8px">
      <div class="flex-row align-center gap-8">
        <h3>${esc(d.cve)}</h3> ${adm(`<span class="pill">${esc(f.run_id)}</span>`)}
        <span class="pill">model ${esc(f.model)} \u00b7 temp ${esc(f.temperature)}</span>
      </div>
      <a class="ghost-btn" href="/fill/run/${esc(f.run_id)}/download">download JSON</a>
    </div>
    <p class="text-sm text-muted">${esc(f.rationale || "")}</p>
    <p class="${fails.length ? "bad-text" : "ok-text"}">domain checks: ${
      fails.length ? fails.map(([k, v]) => esc(k + ": " + v)).join("; ") : "all pass"}</p>
    <div class="data-table-wrap tall">
      <table class="data"><thead><tr><th>id</th><th>slot</th><th>filled value</th>
        <th>status / check</th></tr></thead><tbody>${rows}</tbody></table>
    </div>
  </div>`;
  icons();
}

async function fillViewRun(runId) {
  const r = await fetch("/fill/run/" + runId);
  if (r.ok) { fillRenderRun(await r.json()); fillTab("one"); }
}

async function fillLoadRuns() {
  const j = await getJson("/fill/runs");
  el("fill-runs-count").textContent = j.count + " runs";
  document.querySelector("#fill-runs-table tbody").innerHTML = j.rows.map((x) => `
    <tr><td><a href="#" data-run="${esc(x.run_id)}">${IS_ADMIN ? esc(x.run_id) : "view run"}</a></td>
        <td>${esc(x.cve)}</td><td>${esc(x.stratum)}</td><td>${esc(x.model)}</td>
        <td>${esc(x.temperature)}</td>
        <td class="${x.domain_check_failures.length ? "bad-text" : "ok-text"}">${
          x.domain_check_failures.length ? esc(x.domain_check_failures.join(", ")) : "all pass"}</td>
        <td>${adm(esc(x.filled_at))}</td>
        <td><a href="/fill/run/${esc(x.run_id)}/download">download</a></td>
    </tr>`).join("");
  document.querySelectorAll("#fill-runs-table a[data-run]").forEach((a) =>
    a.addEventListener("click", (ev) => { ev.preventDefault(); fillViewRun(a.getAttribute("data-run")); }));
}

async function fillLoadDet() {
  const box = el("fill-det-summary");
  try {
    const j = await getJson("/fill/identicality");
    const s = j.summary;
    box.innerHTML = `CVEs with fills: <b>${j.n_cves_with_fills}</b> \u00b7
      scored (k>=2): <b>${j.n_cves_scored}</b> \u00b7
      whole-matrix agreement F mean: <b>${s.whole_matrix_agreement_F_mean == null ? "n/a" : s.whole_matrix_agreement_F_mean}</b>`;
    if (!j.n_cves_scored) {
      el("fill-det-bars").innerHTML =
        '<p class="text-sm text-muted">No CVE has 2 or more fill runs yet. Fill the same CVE repeatedly, then reload.</p>';
      return;
    }
    const ordered = {};
    s.slot_stability_ranking_most_stable_first.forEach((k) => { ordered[k] = s.per_slot_agreement_mean[k]; });
    el("fill-det-bars").innerHTML = barRows(ordered);
    document.querySelector("#fill-det-kappa tbody").innerHTML =
      Object.entries(s.fleiss_kappa_per_slot).map(([k, v]) => `<tr>
        <td>${esc(k)}</td><td>${s.per_slot_agreement_mean[k].toFixed(3)}</td>
        <td>${v.kappa == null ? "n/a" : v.kappa}</td><td>${esc(v.band || "n/a")}</td>
        <td>${v.po == null ? "" : v.po}</td><td>${v.pe == null ? "" : v.pe}</td></tr>`).join("");
    if (j.chain_impact) {
      el("fill-det-impact-note").textContent =
        j.chain_impact.n_pairs_scored + " fill pairs scored against chains. " + j.chain_impact.note;
      document.querySelector("#fill-det-impact tbody").innerHTML =
        Object.entries(j.chain_impact.per_slot).map(([k, v]) => `<tr>
          <td>${esc(k)}</td>
          <td>${v.p_chain_diff_given_slot_diff == null ? "n/a" : v.p_chain_diff_given_slot_diff.toFixed(3)}</td>
          <td>${v.n_slot_diff_pairs}</td>
          <td>${v.p_chain_diff_given_slot_agree == null ? "n/a" : v.p_chain_diff_given_slot_agree.toFixed(3)}</td>
          <td>${v.n_slot_agree_pairs}</td>
          <td><b>${v.impact_risk_difference == null ? "n/a" : v.impact_risk_difference}</b></td></tr>`).join("");
    } else {
      el("fill-det-impact-note").textContent = "No chains directory found; impact skipped.";
    }
    document.querySelector("#fill-det-cves tbody").innerHTML =
      j.groups.map((g) => {
        const worst = Object.entries(g.per_slot_agreement)
          .sort((a, b) => a[1] - b[1]).slice(0, 3)
          .map(([k, v]) => `${k} (${v.toFixed(2)})`).join(", ");
        return `<tr><td>${esc(g.cve)}</td><td>${g.k_fills}</td>
          <td>${g.n_pairs}</td>
          <td>${g.whole_matrix_agreement_F.toFixed(3)}</td>
          <td>[${g.F_wilson95[0]}, ${g.F_wilson95[1]}]</td>
          <td>${worst}</td></tr>`;
      }).join("");
  } catch (e) { box.textContent = String(e); }
}

// =========================================================================
// VIEW: CHAINS AND IDENTICALITY  (ported from /chains/ui)
// =========================================================================

let chainsLoaded = false;

function chainsInit() {
  if (chainsLoaded) { return; }
  chainsLoaded = true;
  bindSubtabs("chains-tabs", "chains", (name) => {
    if (name === "dash") chainsLoadDash();
    if (name === "cross") chainsLoadCross();
  });
  guardClick("chains-gen-btn", () => chainsGenNow());
  el("chains-x-mock").addEventListener("change", () => chainsLoadDash());
  guardClick("chains-ev-btn", () => chainsGenEvidence());
  chainsLoadFiles();
}

function chainsTab(name) { showSubtab("chains-tabs", "chains", name, (n) => {
  if (n === "dash") chainsLoadDash();
  if (n === "cross") chainsLoadCross();
}); }

async function chainsLoadFiles() {
  try {
    const j = await getJson("/chains/list");
    el("chains-files-count").textContent = j.count + " files";
    el("chains-files-body").innerHTML = j.rows.map((r) => `
     <tr><td>${esc(r.cve)}</td><td>${r.n_groups}</td><td>${r.n_chains}</td>
     <td><a href="#" data-cve="${esc(r.cve)}">view</a>
         \u00b7 <a href="/chains/cve/${esc(r.cve)}/download">download</a></td></tr>`).join("");
    document.querySelectorAll("#chains-files-body a[data-cve]").forEach((a) =>
      a.addEventListener("click", (ev) => { ev.preventDefault(); chainsViewCve(a.getAttribute("data-cve")); }));
    setDot("chains", "ok");
  } catch (e) {
    el("chains-files-body").innerHTML = `<tr><td colspan="4" class="err-block">${esc(String(e))}</td></tr>`;
    setDot("chains", "err");
  }
}

function chainsWeakBox(w) {
  const fin = w.is_final ? "fin" : "con";
  return `<div class="wk">
   <div class="box cause"><b>cause</b>${esc(w.cause)}</div><div class="arrow">\u2192</div>
   <div class="box op"><b>operation (${esc(w["class"])})</b>${esc(w.operation)}</div><div class="arrow">\u2192</div>
   <div class="box ${fin}"><b>${w.is_final ? "final error" : "consequence"}</b>${esc(w.consequence)}</div>
  </div>`;
}

async function chainsViewCve(cve) {
  const j = await getJson("/chains/cve/" + cve);
  el("chains-view").innerHTML = j.map((g, gi) => `
   <div class="glass-panel grp flex-col gap-8">
    <div class="flex-row align-center gap-8" style="flex-wrap:wrap">
      <h3>${esc(g.cve)}</h3>
      <span class="pill">group ${gi + 1}${adm(` \u00b7 ${esc((g.matrix_key || "").slice(0, 12))}\u2026`)}</span>
      <span class="pill">${g.chains.length} chain(s)</span>
    </div>
    <details class="muted-details"><summary>slot-matrix</summary>
     <pre class="mini">${esc(JSON.stringify(g["slot-matrix"], null, 1))}</pre></details>
    ${g.chains.map((e, i) => `
      <div class="mt-8"><b class="text-sm text-muted">chain ${i + 1}</b>
       ${e.run && e.run.mock ? '<span class="tag mock">MOCK</span>' : ""}
       <span class="text-sm text-muted">${adm(esc(e.run ? e.run.generated_at : "")
         + ` \u00b7 sha ${esc((e.run ? e.run.chain_sha256 : "").slice(0, 12))}\u2026`)}
        ${e.run && e.run.verifier ? (" \u00b7 verifier " + (e.run.verifier.ok ? "ok" : "flags")) : ""}</span>
       ${(e.chain.weaknesses || []).map(chainsWeakBox).join('<div class="propagate-note">\u2193 propagates</div>')}
       <div class="text-sm text-muted">failure(s): ${esc((e.chain.failures || []).map((f) => f["class"]).join(", "))}</div>
      </div>`).join("")}
   </div>`).join("");
  el("chains-view").scrollIntoView({ behavior: "smooth", block: "start" });
  icons();
}

async function chainsGenNow() {
  navigate("chains");
  const cve = el("chains-gen-cve").value.trim();
  const mock = el("chains-gen-mock").checked;
  const m = el("chains-gen-msg");
  if (!cve) { m.textContent = "enter a CVE"; return; }
  m.textContent = "running...";
  setStatus("Generating a BF chain for " + cve, "running");
  try {
    await postJson("/chains/generate", { cve, repeat: 1, mock });
    m.textContent = "done";
    setStatus("Chain generated", "success");
    await chainsLoadFiles();
    chainsViewCve(cve.toUpperCase());
  } catch (e) {
    m.textContent = "error: " + String(e);
    setStatus("Chain generation failed", "error");
  }
}

async function chainsGenEvidence() {
  const cve = el("chains-ev-cve").value.trim();
  const rounds = parseInt(el("chains-ev-rounds").value) || 1;
  const st = el("chains-ev-status");
  if (!cve) { st.textContent = "enter a CVE"; return; }
  st.textContent = "generating " + rounds + " rounds...";
  setStatus(`Generating ${rounds} evidence chains for ${cve}`, "running");
  try {
    const j = await postJson("/chains/generate_evidence", { cve: cve, rounds: rounds });
    st.textContent = "done: " + j.runs.length + " evidence chains";
    setStatus("Evidence chains generated", "success");
    chainsLoadCross();
  } catch (e) {
    st.textContent = "error: " + String(e);
    setStatus("Evidence chain generation failed", "error");
  }
}

async function chainsLoadCross() {
  const box = el("chains-cross-summary");
  try {
    const j = await getJson("/chains/cross_similarity");
    const s = j.summary;
    if (!s.n_cves) {
      box.innerHTML = '<p class="text-sm text-muted">No CVE yet has both a slots-based and an evidence-based chains file. Generate slots-chains (Chains browser) and evidence-chains (above), then reload.</p>';
      el("chains-cross-bars").innerHTML = "";
      document.querySelector("#chains-cross-cves tbody").innerHTML = "";
      return;
    }
    box.innerHTML = `CVEs compared: <b>${s.n_cves}</b> \u00b7
      mean structural similarity S: <b>${s.mean_structural_similarity_S}</b> \u00b7
      exact-match rate: <b>${s.exact_match_rate}</b>
      (Wilson95 [${s.exact_match_wilson95[0]}, ${s.exact_match_wilson95[1]}])`;
    el("chains-cross-bars").innerHTML = barRows(s.per_axis_agreement_rate);
    const pinBy = {};
    (j.pins || []).forEach((p) => { pinBy[p.cve] = p; });
    document.querySelector("#chains-cross-cves tbody").innerHTML = j.rows.map((row) => {
      const pin = pinBy[row.cve] || {};
      return `<tr><td>${esc(row.cve)}</td>
        <td>${row.exact_match ? "yes" : "no"}</td>
        <td>${row.structural_similarity_S.toFixed(3)}</td>
        <td>${row.per_axis_agreement.sink_consequence ? "match" : "differ"}</td>
        <td>${row.per_axis_agreement.root_cause ? "match" : "differ"}</td>
        <td>${row.per_axis_agreement.chain_length ? "match" : "differ"}</td>
        <td class="text-muted">${esc(pin.slots_pin_method || "")} ${pin.slots_modal_share != null ? "(" + pin.slots_modal_share + ")" : ""}</td>
        <td class="text-muted">${esc(pin.evidence_pin_method || "")} ${pin.evidence_modal_share != null ? "(" + pin.evidence_modal_share + ")" : ""}</td>
        </tr>`;
    }).join("");
  } catch (e) { box.textContent = String(e); }
}

async function chainsLoadDash() {
  const xm = el("chains-x-mock").checked ? 1 : 0;
  const j = await getJson("/chains/identicality?exclude_mock=" + xm);
  const s = j.summary;
  el("chains-dash-summary").textContent =
    `${j.n_files} files \u00b7 ${j.n_scored_groups} scored groups (k>=2)` +
    (s.exact_determinism_D ? ` \u00b7 mean D ${s.exact_determinism_D.mean.toFixed(4)} \u00b7 mean S ${s.structural_similarity_S.mean.toFixed(4)} \u00b7 fully deterministic ${s.fully_deterministic_groups}/${j.n_scored_groups}` : "");
  el("chains-histD").innerHTML =
    j.groups.length ? histogram(j.groups.map((g) => g.exact_determinism_D)) : '<span class="text-sm text-muted">no scored groups yet</span>';
  el("chains-axes").innerHTML = s.per_axis_agreement_mean ? barRows(s.per_axis_agreement_mean) : "";
  el("chains-dash-body").innerHTML = j.groups.map((g) => `
   <tr><td>${esc(g.cve)}</td><td class="text-muted">${adm(esc(g.matrix_key.slice(0, 10)) + "\u2026")}</td>
   <td>${g.k_chains}</td><td>${g.exact_determinism_D.toFixed(4)}</td>
   <td class="text-muted">[${g.exact_D_wilson95[0].toFixed(3)}, ${g.exact_D_wilson95[1].toFixed(3)}]</td>
   <td>${g.structural_similarity_S.toFixed(4)}</td><td>${g.n_variants}</td>
   <td>${g.modal_share.toFixed(3)}</td><td>${g.normalized_entropy.toFixed(3)}</td>
   <td>${g.mock ? '<span class="tag mock">MOCK</span>' : ""}</td></tr>`).join("");
}

// --- Boot ----------------------------------------------------------------

const VIEW_INIT = {
  explorer: explorerInit,
  slots: slotsInit,
  fill: fillInit,
  chains: chainsInit,
};

document.addEventListener("DOMContentLoaded", () => {
  guardClick("analyze-btn", headerAction);
  el("cve-input").addEventListener("keydown", (ev) => { if (ev.key === "Enter") headerAction(); });
  guardClick("btn-ref", explorerReference);
  guardClick("btn-gen", explorerModel);
  document.querySelectorAll(".step-item[data-route]").forEach((btn) =>
    btn.addEventListener("click", () => navigate(btn.getAttribute("data-route"))));
  window.addEventListener("hashchange", () => applyRoute(currentHashRoute() || "explorer"));
  applyRoute(currentHashRoute() || (ROUTES.includes(INITIAL_ROUTE) ? INITIAL_ROUTE : "explorer"));
  setStatus("Ready \u00b7 " + (IS_ADMIN ? "administrator mode" : "user mode"), "idle");
  icons();
});
