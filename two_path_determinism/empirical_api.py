#!/usr/bin/env python3
"""Empirical walkthrough API and page (additive router).

Endpoints (all JSON, mirroring the house router style):
  POST /empirical/session                 {cve} -> new session
  POST /empirical/session/{sid}/evidence  collect the evidence bundle
  POST /empirical/session/{sid}/step      execute the next algorithm step
  GET  /empirical/session/{sid}           full session state
  GET  /empirical/session/{sid}/chain     the chain so far (+ verification
                                          once the derivation is complete)
  GET  /empirical/ui                      the walkthrough page

The page drives the intended workflow: the user enters a CVE, collects the
evidence and sees which evidence types arrived, then executes one
empirical step at a time and walks the end-to-end procedure; the final
view is the generated full chain with its three-tier verification result.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

import config
import empirical_steps as E
import evidence as evidence_mod
import manual_api
import ui_common
from llm_client import LLMError
from verify_chain import verify_chain

NOTATION_PATH = Path(__file__).resolve().parent / "EMPIRICAL_NOTATION.md"


def _disclose(setting: str) -> bool:
    """Whether one implementation-revealing element may render.

    ADMIN sees everything: an administrator is entitled to the internals. In
    USER mode the element renders only when its dedicated key is true. Every
    key defaults to true, so the gate opts out per element rather than in.
    """
    if str(getattr(config, "RUN_MODE", "ADMIN")).upper() != "USER":
        return True
    return bool(getattr(config, setting, True))


def _disclosure_flags() -> dict:
    return {
        "step_query": _disclose("UI_SHOW_STEP_QUERY"),
        "step_mode": _disclose("UI_SHOW_STEP_MODE"),
        "step_layer": _disclose("UI_SHOW_STEP_LAYER"),
        "session_id": _disclose("UI_SHOW_SESSION_ID"),
        "evidence_details": _disclose("UI_SHOW_EVIDENCE_DETAILS"),
        "stopping_point": _disclose("UI_SHOW_STOPPING_POINT"),
    }

router = APIRouter(prefix="/empirical", tags=["empirical-walkthrough"])


class SessionRequest(BaseModel):
    cve: str


@router.post("/session")
def new_session(req: SessionRequest):
    try:
        s = E.create_session(req.cve)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return s.state()


@router.post("/session/{sid}/evidence")
def collect_evidence(sid: str):
    try:
        s = E.get_session(sid)
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown session")
    bundle, from_store = evidence_mod.get_bundle(
        s.cve,
        nvd_key=config.NVD_API_KEY or None,
        gh_token=config.GITHUB_TOKEN or None,
        max_links=config.EVIDENCE_MAX_LINKS,
        advisory_pages=config.EVIDENCE_ADVISORY_PAGES,
        dynamic_hosts=config.EVIDENCE_DYNAMIC_HOSTS)
    s.evidence = evidence_mod.strip_contamination(bundle)
    s.evidence_summary = E.summarize_evidence(s.evidence)
    return {"session_id": s.id, "from_store": from_store,
            "evidence_summary": s.evidence_summary,
            "next_step": s.next_step_label()}


@router.post("/session/{sid}/step")
def execute_step(sid: str):
    try:
        s = E.get_session(sid)
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown session")
    if s.done:
        raise HTTPException(status_code=409, detail="derivation complete")
    try:
        rec = s.execute_next()
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=f"LLM oracle: {exc}")
    return {"record": rec, "next_step": s.next_step_label(),
            "done": s.done, "error": s.error,
            "layers": s.layers, "failure": s.failure}


@router.get("/session/{sid}/evidence/details")
def evidence_details(sid: str):
    """Per-type detail behind the evidence pills (W2).

    A count with no identity is not actionable: `fetch failures (1)` does not
    say which source failed, at which URL, or why. This returns the identity
    the bundle already holds, so nothing new is fetched. Answer-encoding
    fields are never exposed here; the bundle was stripped at collection time
    under the clean-evidence policy, and this view reads that stripped bundle.
    """
    try:
        s = E.get_session(sid)
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown session")
    if s.evidence is None:
        raise HTTPException(status_code=409, detail="evidence not collected")
    if not _disclose("UI_SHOW_EVIDENCE_DETAILS"):
        raise HTTPException(status_code=403,
                            detail="evidence detail disabled by configuration")
    ev = s.evidence
    return {"session_id": s.id, "cve": s.cve,
            "details": E.evidence_details(ev),
            "summary": s.evidence_summary}


@router.get("/notation", response_class=HTMLResponse)
def notation_page():
    """The notation reference: what TABLE_A holds, what =~ asserts."""
    md = NOTATION_PATH.read_text(encoding="utf-8")
    return (manual_api.PAGE_TMPL
            .replace("__NAV__", ui_common.nav_html("notation"))
            .replace("__FOOTER__", ui_common.footer_html())
            .replace("__BODY__", manual_api.render_markdown(md))
            .replace('<a class="ghost-btn doc-dl" href="/manual/download">'
                     'download as markdown</a>', ""))


@router.get("/session/{sid}")
def session_state(sid: str):
    try:
        return E.get_session(sid).state()
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown session")


def _verifier_view(chain: dict) -> dict:
    """Translate the walkthrough's chain projection into the schema
    verify_chain() documents.

    The walkthrough's EmpiricalSession.chain() emits the chain root first with
    a ``failure`` list of BF failure-class strings, and its weakness objects
    carry no ``step`` and no ``is_final``. verify_chain() instead keys on a
    per-weakness ``step`` (1-based) and ``is_final`` flag and on a top-level
    ``failures`` list of ``{"class": ...}`` objects. Only the field shape
    differs, not the chain content, so this adapter adds the structural fields
    the verifier reads and renames the failure list; it introduces no BF logic
    of its own. The chain is already root first, so the sink is the last
    weakness, which is the one flagged ``is_final``. Any real defect (for
    example a completed chain whose last consequence is not a final-error
    value) still surfaces as a violation; the adapter only supplies the fields,
    it does not suppress checks.
    """
    ws = chain.get("weaknesses", []) or []
    n = len(ws)
    weaknesses = [dict(w, step=i + 1, is_final=(i == n - 1))
                  for i, w in enumerate(ws)]
    failures = [{"class": f} for f in (chain.get("failure") or [])]
    return {"cve": chain.get("cve"),
            "weaknesses": weaknesses,
            "failures": failures}


@router.get("/session/{sid}/chain")
def session_chain(sid: str):
    try:
        s = E.get_session(sid)
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown session")
    chain = s.chain()
    out = {"chain": chain}
    if chain["complete"]:
        try:
            # Verify against the verifier's own schema, not the walkthrough's
            # projection shape (which omits step/is_final and names the failure
            # list differently); otherwise every chain false-fails on missing
            # fields. The rendered chain view still receives the unchanged
            # projection under out["chain"].
            out["verification"] = verify_chain(_verifier_view(chain))
        except Exception as exc:  # verification must never crash the view
            out["verification"] = {"error": str(exc)[:300]}
    return out


# ---------------------------------------------------------------------------
# The walkthrough page.
#
# Chrome: the page links /static/styles.css and adds no navigation rules of
# its own. Every other page already does this; the empirical page used to
# inject its own dark navigation CSS, which is why the bar changed appearance
# on navigation. Page-specific rules below use the same design tokens.
# ---------------------------------------------------------------------------
_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>cve2bf - Empirical Walkthrough</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/static/styles.css">
<style>
 /* Step role colors follow COLOR_SCHEME.md, so the application and the
    documentation name the same role with the same hue. */
 .emp-main{max-width:1080px;margin:18px auto;padding:0 16px}
 .emp-card{background:var(--panel-bg);border:1px solid var(--panel-border);
   border-radius:10px;padding:14px 16px;margin:12px 0}
 .emp-card h2{font-size:15px;margin:2px 0 10px;color:var(--text-primary)}
 .emp-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
 .emp-hint{font-size:12px;color:var(--text-muted)}
 input.emp-cve{padding:8px 10px;border:1px solid var(--panel-border);
   border-radius:8px;width:230px;font:13px var(--font-family)}
 button.emp-btn{padding:8px 14px;border:0;border-radius:8px;
   background:var(--color-primary);color:#fff;cursor:pointer;
   font:13px var(--font-family);display:inline-flex;align-items:center;gap:8px}
 button.emp-btn:disabled{background:var(--text-muted);cursor:default}
 /* W1: request-in-flight indicator */
 .spinner{width:13px;height:13px;border:2px solid rgba(255,255,255,.45);
   border-top-color:#fff;border-radius:50%;display:inline-block;
   animation:emp-spin .7s linear infinite}
 @keyframes emp-spin{to{transform:rotate(360deg)}}
 .emp-wait{font-size:12px;color:var(--text-muted);margin-left:6px}
 /* W2: evidence pills and their detail panel */
 .pill{display:inline-block;background:#E8F1F8;color:#12365B;
   border:1px solid #1F4E79;border-radius:999px;padding:2px 10px;
   margin:2px 4px 2px 0;font-size:12px;cursor:pointer}
 .pill:hover{outline:2px solid var(--color-accent);outline-offset:1px}
 .pill.miss{background:#FEE2E2;color:#7F1D1D;border-color:#991B1B}
 .pill[aria-expanded="true"]{box-shadow:0 0 0 2px var(--color-accent)}
 .ev-detail{margin-top:10px;border:1px solid var(--panel-border);
   border-radius:8px;padding:10px;background:var(--bg-secondary)}
 .ev-detail table{border-collapse:collapse;width:100%;font-size:12px}
 .ev-detail th,.ev-detail td{border-bottom:1px solid var(--panel-border);
   padding:4px 6px;text-align:left;vertical-align:top}
 .ev-detail th{color:var(--text-muted);font-weight:600}
 .ev-detail code{font-family:ui-monospace,Consolas,monospace;font-size:11px}
 /* W5: one color per lookup type, each step independently collapsible */
 details.step{border-left:4px solid var(--text-muted);border-radius:6px;
   padding:6px 10px;margin:8px 0;background:var(--bg-secondary)}
 details.step>summary{cursor:pointer;font-weight:600;font-size:13px;
   list-style:none;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
 details.step>summary::-webkit-details-marker{display:none}
 details.step>summary::before{content:"\\25B8";display:inline-block;
   transition:transform .15s;color:var(--text-muted)}
 details.step[open]>summary::before{transform:rotate(90deg)}
 .step-badge{font-size:11px;font-weight:600;border-radius:999px;
   padding:1px 8px;border:1px solid currentColor}
 .step .q{font-family:ui-monospace,Consolas,monospace;font-size:12px;
   color:var(--text-secondary);margin:6px 0}
 .step .just{font-size:13px;color:var(--text-primary);margin-top:4px}
 .step .cursor{font-size:11px;color:var(--text-muted);margin-top:4px}
 .step .res{font-size:13px;margin-top:4px}
 .step-failure{border-left-color:#334155;background:#F1F5F9;color:#0F172A}
 .step-consequence{border-left-color:#C2410C;background:#FFF1E6;color:#7C2D12}
 .step-class{border-left-color:#1F4E79;background:#E8F1F8;color:#12365B}
 .step-operation{border-left-color:#3730A3;background:#EEF2FF;color:#312E81}
 .step-cause{border-left-color:#B45309;background:#FEF3C7;color:#78350F}
 .step-opattr{border-left-color:#0F766E;background:#ECFDFA;color:#134E4A}
 .step-opnattr{border-left-color:#0F766E;background:#F0FDFA;color:#134E4A}
 .step-stopping{border-left-color:#166534;background:#DCFCE7;color:#14532D}
 .step-crossing{border-left-color:#334155;background:#F8FAFC;color:#0F172A}
 pre.emp{background:#0f172a;color:#e2e8f0;border-radius:8px;padding:10px;
   overflow:auto;font-size:12px}
 .ok{color:#166534;font-weight:700}.bad{color:#991B1B;font-weight:700}
</style></head><body>
__NAV__
<main class="emp-main">
 <div class="emp-card"><h2>1. CVE</h2>
  <div class="emp-row">
   <input id="cve" class="emp-cve" type="text" placeholder="CVE-2022-34835">
   <button id="btnStart" class="emp-btn"><span class="lab">Start session</span></button>
   <span id="sessInfo" class="emp-hint"></span></div></div>
 <div class="emp-card"><h2>2. Evidence</h2>
  <div class="emp-row">
   <button id="btnEvidence" class="emp-btn" disabled><span class="lab">Collect the evidence</span></button>
   <span class="emp-hint">Select any type below to see what was collected, or why an attempt failed.</span></div>
  <div id="evTypes"></div><div id="evDetail"></div></div>
 <div class="emp-card"><h2>3. Step-wise derivation (Algorithm 1)</h2>
  <div class="emp-row">
   <button id="btnStep" class="emp-btn" disabled><span class="lab">Execute next step</span></button>
   <button id="btnStepAll" class="emp-btn" disabled><span class="lab">Execute all remaining steps</span></button>
   <span id="nextStep" class="emp-hint"></span>
   <a class="emp-hint" href="/empirical/notation" target="_blank"
      title="What TABLE_A holds, what =~ asserts">notation reference</a></div>
  <div id="log"></div></div>
 <div class="emp-card"><h2>4. Generated full chain</h2>
  <div class="emp-row">
   <button id="btnChain" class="emp-btn" disabled><span class="lab">Show chain and verification</span></button></div>
  <div id="chain"></div></div>
</main>
<script>
const SHOW = __CVE2BF_DISCLOSE__;
let SID = null, EVDETAIL = null, OPENPILL = null;
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"]/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

async function j(url, opts){
  const r = await fetch(url, opts || {});
  const b = await r.json().catch(() => ({}));
  if(!r.ok) throw new Error(b.detail || r.statusText);
  return b;
}

/* W1: one busy helper for every request-issuing button. The label is swapped
   for a spinner, the control is disabled, and the resting state is restored
   in a finally block so no error path can strand the loader. */
function busy(btn, on, waitText){
  const lab = btn.querySelector('.lab');
  if(on){
    btn.dataset.lab = lab.textContent;
    btn.disabled = true;
    lab.innerHTML = '<span class="spinner"></span>';
    let w = btn.parentNode.querySelector('.emp-wait');
    if(!w){ w = document.createElement('span'); w.className = 'emp-wait';
            btn.parentNode.insertBefore(w, btn.nextSibling); }
    w.textContent = waitText || 'working...';
  } else {
    lab.textContent = btn.dataset.lab || lab.textContent;
    btn.disabled = false;
    const w = btn.parentNode.querySelector('.emp-wait');
    if(w) w.remove();
  }
}

$('btnStart').onclick = async () => {
  const b = $('btnStart');
  busy(b, true, 'starting session...');
  try{
    const s = await j('/empirical/session', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({cve: $('cve').value.trim()})});
    SID = s.session_id;
    $('sessInfo').textContent = SHOW.session_id
      ? ('session ' + SID + ' for ' + s.cve) : ('CVE ' + s.cve);
    $('btnEvidence').disabled = false;
    $('log').innerHTML=''; $('chain').innerHTML=''; $('evTypes').innerHTML='';
    $('evDetail').innerHTML=''; $('nextStep').textContent='';
    $('btnStep').disabled = true; $('btnStepAll').disabled = true;
    $('btnChain').disabled = true;
    EVDETAIL = null; OPENPILL = null;
  } catch(e){ alert(e.message); }
  finally { busy(b, false); }
};

$('btnEvidence').onclick = async () => {
  const b = $('btnEvidence');
  busy(b, true, 'fetching advisory, code and references...');
  try{
    const r = await j('/empirical/session/' + SID + '/evidence', {method:'POST'});
    renderPills(r.evidence_summary);
    $('btnStep').disabled = false; $('btnStepAll').disabled = false;
    $('nextStep').textContent = 'next: ' + r.next_step;
  } catch(e){ alert(e.message); }
  finally { busy(b, false); }
};

/* W2: every pill opens the identity behind its count. */
function renderPills(s){
  let h = '';
  for(const k of Object.keys(s)){
    const v = s[k];
    const ok = (typeof v === 'boolean') ? v : (v > 0 && k !== 'fetch_failures');
    const bad = (k === 'fetch_failures' && v > 0) || (!ok && k !== 'fetch_failures');
    const label = k.replaceAll('_',' ') + (typeof v === 'number' ? ' (' + v + ')' : '');
    h += '<span class="pill' + (bad ? ' miss' : '') + '" data-k="' + k +
         '" role="button" tabindex="0" aria-expanded="false">' + esc(label) + '</span>';
  }
  $('evTypes').innerHTML = h;
  if(!SHOW.evidence_details) return;
  $('evTypes').querySelectorAll('.pill').forEach(el => {
    el.onclick = () => showDetail(el.dataset.k, el);
    el.onkeydown = (e) => { if(e.key === 'Enter' || e.key === ' '){
      e.preventDefault(); showDetail(el.dataset.k, el); } };
  });
}

async function showDetail(key, el){
  if(OPENPILL === el){
    $('evDetail').innerHTML = '';
    el.setAttribute('aria-expanded','false'); OPENPILL = null; return;
  }
  $('evTypes').querySelectorAll('.pill').forEach(
    p => p.setAttribute('aria-expanded','false'));
  el.setAttribute('aria-expanded','true'); OPENPILL = el;
  try{
    if(!EVDETAIL)
      EVDETAIL = await j('/empirical/session/' + SID + '/evidence/details');
    const rows = (EVDETAIL.details || {})[key] || [];
    if(!rows.length){
      $('evDetail').innerHTML = '<div class="ev-detail"><b>' +
        esc(key.replaceAll('_',' ')) + '</b>: nothing was collected for this type.</div>';
      return;
    }
    const cols = [...new Set(rows.flatMap(r => Object.keys(r)))];
    let h = '<div class="ev-detail"><b>' + esc(key.replaceAll('_',' ')) +
            '</b> &middot; ' + rows.length + ' item(s)<table><tr>' +
            cols.map(c => '<th>' + esc(c) + '</th>').join('') + '</tr>';
    for(const r of rows)
      h += '<tr>' + cols.map(c => '<td><code>' +
           esc(r[c] === undefined ? '' : r[c]) + '</code></td>').join('') + '</tr>';
    $('evDetail').innerHTML = h + '</table></div>';
  } catch(e){
    $('evDetail').innerHTML = '<div class="ev-detail bad">' + esc(e.message) + '</div>';
  }
}

/* W5: one role color per lookup type, mirroring COLOR_SCHEME.md. */
function stepClass(label){
  if(label.startsWith('FAILURE')) return 'step-failure';
  if(label.startsWith('CONSEQUENCE')) return 'step-consequence';
  if(label.startsWith('CLASS')) return 'step-class';
  if(label.startsWith('OPERATION')) return 'step-operation';
  if(label.startsWith('CAUSE')) return 'step-cause';
  if(label.startsWith('OP-ATTR')) return 'step-opattr';
  if(label.startsWith('OPN-ATTR')) return 'step-opnattr';
  if(label.startsWith('STOPPING')) return 'step-stopping';
  if(label.startsWith('CROSSING')) return 'step-crossing';
  return '';
}

/* One derivation step. Shared by the single-step and the run-all buttons.
   Returns the response record so the caller can decide whether to continue. */
async function execOneStep(){
  const r = await j('/empirical/session/' + SID + '/step', {method:'POST'});
  $('log').appendChild(renderStep(r.record));
  if(r.done){
    $('nextStep').innerHTML = r.error
      ? '<span class="bad">aborted: ' + esc(r.error) + '</span>'
      : '<span class="ok">derivation complete</span>';
    $('btnChain').disabled = false;
  } else {
    $('nextStep').textContent = 'next: ' + r.next_step;
  }
  return r;
}

$('btnStep').onclick = async () => {
  const b = $('btnStep');
  busy(b, true, 'asking the oracle...');
  $('btnStepAll').disabled = true;
  try{ await execOneStep(); }
  catch(e){ alert(e.message); }
  finally {
    busy(b, false);
    if($('btnChain').disabled === false){
      $('btnStep').disabled = true; $('btnStepAll').disabled = true;
    } else {
      $('btnStepAll').disabled = false;
    }
  }
};

/* Run every remaining step of the derivation
   until the derivation reports done, appending each step panel as it lands.
   Both step buttons stay disabled for the whole run; the iteration cap is a
   backstop far above any legal derivation length. */
$('btnStepAll').onclick = async () => {
  const b = $('btnStepAll');
  busy(b, true, 'running all remaining steps...');
  $('btnStep').disabled = true;
  try{
    for(let i = 0; i < 300; i++){
      const r = await execOneStep();
      if(r.done) break;
    }
  } catch(e){ alert(e.message); }
  finally {
    busy(b, false);
    if($('btnChain').disabled === false){
      $('btnStep').disabled = true; $('btnStepAll').disabled = true;
    } else {
      $('btnStep').disabled = false;
    }
  }
};

function renderStep(rec){
  const d = document.createElement('details');
  d.className = 'step ' + stepClass(rec.label);
  d.open = true;
  const layer = SHOW.step_layer ? (' &middot; S' + rec.layer) : '';
  const mode = SHOW.step_mode
    ? ' <span class="step-badge">' + esc(rec.mode) + '</span>' : '';
  const q = (SHOW.step_query && rec.query)
    ? '<div class="q">' + esc(rec.query) +
      ' <a href="/empirical/notation" target="_blank" title="explain this notation">?</a></div>'
    : '';
  const sp = (SHOW.stopping_point && rec.stopping_point)
    ? '<div class="cursor">read ' + esc(rec.stopping_point.evidence_key) +
      ' up to line ' + esc(rec.stopping_point.last_line) +
      (rec.stopping_point.anchor
        ? ' &middot; anchor: <code>' + esc(rec.stopping_point.anchor) + '</code>' : '') +
      '</div>' : '';
  d.innerHTML =
    '<summary>Step ' + rec.step + ' &middot; ' + esc(rec.label) + layer + mode + '</summary>' +
    q + '<div class="res"><b>result:</b> ' + esc(JSON.stringify(rec.result)) + '</div>' +
    (rec.justification ? '<div class="just">' + esc(rec.justification) + '</div>' : '') +
    sp;
  return d;
}

/* Render the derived chain in the same
   visual language as the explorer's model view (#btn-gen): one wk row per
   weakness (cause, operation, consequence boxes), propagate notes between
   links, the failure card, and the tag legend. The classes .wk, .box,
   .failure-card, and .tag come from the one shared stylesheet, so the two
   pages cannot drift apart. The raw JSON stays available under a collapsed
   details panel. */
function chainFigureHtml(chain){
  const ws = chain.weaknesses || [];
  let h = '';
  ws.forEach((w, i) => {
    const fin = (i === ws.length - 1);
    const attrs = Object.entries(w.attributes || {})
      .map(([k, v]) => esc(k) + ': ' + esc(v)).join(' &middot; ');
    h += '<div class="wk">' +
      '<div class="box cause"><b>cause &middot; BF class ' + esc(w.class || '') +
        '</b>' + esc(w.cause || '') + '</div>' +
      '<div class="arrow">&rarr;</div>' +
      '<div class="box op"><b>operation</b>' + esc(w.operation || '') +
        (attrs ? ' <span class="text-sm text-muted">' + attrs + '</span>' : '') +
      '</div>' +
      '<div class="arrow">&rarr;</div>' +
      '<div class="box ' + (fin ? 'fin' : 'con') + '"><b>' +
        (fin ? 'final error' : 'consequence') + '</b>' + esc(w.consequence || '') +
        ' <span class="text-sm text-muted">' +
        (fin ? 'Final Error' : 'Error - propagates') + '</span></div>' +
      '</div>';
    if(!fin){
      h += '<div class="propagate-note">&darr; ' + esc(w.consequence || '') +
           ' &rarr; ' + esc(ws[i + 1].cause || '') + '</div>';
    }
  });
  const fails = chain.failure || [];
  if(fails.length){
    h += '<div class="failure-card mt-12" style="max-width:420px">' +
      '<div class="failure-card-header"><h4>Failure: ' +
      fails.map(esc).join(' / ') + '</h4>' +
      '<span class="failure-class-tag">security violation</span></div></div>';
  }
  h += '<div class="tag-container mt-12">' +
    '<span class="tag" style="background:#faebe6;border-color:#c8968c;color:#7a4238">Cause (Bug or Fault)</span>' +
    '<span class="tag" style="background:#ebebff;border-color:#9696fa;color:#3a3a9a">Operation (BF class)</span>' +
    '<span class="tag" style="background:#fcf3dc;border-color:#d2b48c;color:#9a5a10">Consequence (propagates)</span>' +
    '<span class="tag" style="background:#ffe6e6;border-color:#c86464;color:#a83232">Final Error (exploit entry)</span>' +
    '<span class="tag">Failure (security violation)</span>' +
    '</div>';
  return h;
}

function verificationHtml(v){
  if(!v) return '';
  if(v.error){
    return '<div class="err-block">verification unavailable: ' + esc(v.error) + '</div>';
  }
  const okSvg = '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24"' +
    ' viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"' +
    ' stroke-linecap="round" stroke-linejoin="round" class="alert-icon">' +
    '<path d="M3.85 8.62a4 4 0 0 1 4.78-4.77 4 4 0 0 1 6.74 0 4 4 0 0 1 4.78' +
    ' 4.78 4 4 0 0 1 0 6.74 4 4 0 0 1-4.77 4.78 4 4 0 0 1-6.75 0 4 4 0 0 1' +
    '-4.78-4.77 4 4 0 0 1 0-6.76Z"></path><path d="m9 12 2 2 4-4"></path></svg>';
  const vios = v.violations || [];
  if(v.conforms){
    const warn = vios.length
      ? ' (' + vios.length + ' warning' + (vios.length > 1 ? 's' : '') + ')' : '';
    return '<div class="info-alert">' + okSvg +
      '<span><b>Chain verified</b>: conforms to the SP 800-231 constraints' +
      esc(warn) + '.</span></div>';
  }
  const rows = vios.map(x =>
    '<li><b>' + esc(x.severity) + '</b> at ' + esc(x.location) + ': ' +
    esc(x.message) + ' <span class="emp-hint">[' + esc(x.basis) + ']</span></li>').join('');
  return '<div class="err-block"><b>Verification failed.</b><ul>' + rows + '</ul></div>';
}

$('btnChain').onclick = async () => {
  const b = $('btnChain');
  busy(b, true, 'verifying...');
  try{
    const r = await j('/empirical/session/' + SID + '/chain');
    const c = r.chain || {};
    $('chain').innerHTML =
      '<h3 style="margin:10px 0 4px">' + esc(c.cve || '') + '</h3>' +
      '<span class="emp-hint">BF chain, root first &middot; ' +
      (c.weaknesses || []).length + ' weakness(es) &middot; ' +
      (c.complete ? 'complete' : 'incomplete') + '</span>' +
      verificationHtml(r.verification) +
      '<div class="mt-12 overflow-x">' + chainFigureHtml(c) + '</div>' +
      '<details style="margin-top:10px"><summary class="emp-hint" ' +
      'style="cursor:pointer">raw chain and verification JSON</summary>' +
      '<pre class="emp">' + esc(JSON.stringify(r, null, 2)) + '</pre></details>';
  } catch(e){ alert(e.message); }
  finally { busy(b, false); }
};
</script>
__FOOTER__
</body></html>"""


@router.get("/ui", response_class=HTMLResponse)
def empirical_ui():
    """The walkthrough page.

    The navigation is substituted from the one shared builder and styled by
    the one shared stylesheet, so this page cannot disagree with the rest of
    the application. The disclosure flags are resolved per request, so an
    operator can flip a key without a restart.
    """
    import json as _json
    return (_PAGE
            .replace("__NAV__", ui_common.nav_html("empirical"))
            .replace("__FOOTER__", ui_common.footer_html())
            .replace("__CVE2BF_DISCLOSE__", _json.dumps(_disclosure_flags())))
