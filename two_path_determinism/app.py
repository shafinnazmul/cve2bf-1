#!/usr/bin/env python3
"""CVE-to-BF knowledge graph explorer (FastAPI, in-process rdflib).

Architecture selections: B3-A (in-process rdflib store, no server), A4-B (JSON
API + lightweight JS graph front end), P5-A (stubbed /generate seam for the
deployed agent, with SHACL validation already wired in).

Run:
    pip install fastapi uvicorn rdflib pyshacl
    uvicorn app:app --reload
Then open http://127.0.0.1:8000/

Phase two: replace the body of generate_chain() with a call to the deployed
model. The response schema, the SHACL validation, and the render view do not
change, so the agent drops in without restructuring.
"""

import hashlib
import os
from pathlib import Path
from typing import Any, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import json as _json
import rdflib
from rdflib import Graph, Namespace, Literal
from rdflib.namespace import RDF, RDFS, XSD
from pyshacl import validate as shacl_validate

# the three-tier neurosymbolic verifier (vocabulary, structure, semantics)
from verify_chain import verify_chain
import bf_vocab as V
# the LLM boundary (Steps 1 to 6): pure, FastAPI-free, unit-testable
from llm_client import (build_prompt, build_feedback_prompt, call_llm,
                        coerce_to_chain, build_chain_schema, DEFAULT_STOP,
                        LLMError, LLMHTTPError, LLMParseError)
# structured per-session, per-day journey logging
import journey
# evidence enrichment (NVD advisory + GitHub patch) with contamination guard
import evidence as evidence_mod
# centralized configuration: defaults, external config.toml, env overrides
import config
# per-CVE candidate-slots generation UI and API (additive router)
from slots_api import router as slots_router
# BF-chain generation and identicality analytics (additive router)
from chains_api import router as chains_router
# LLM slot filling UI and API (additive router)
from fill_api import router as fill_router
import ui_common
from manual_api import router as manual_router
# empirical step-wise walkthrough (additive router)
from empirical_api import router as empirical_router
from manual_api import glossary_router

HERE = Path(__file__).resolve().parent

# ---- configuration, sourced from the config module --------------------
# Precedence is environment variable, then config.toml, then built-in default,
# resolved once at import (so every launch or --reload re-reads it).
LLM_BASE_URL = config.LLM_BASE_URL
LLM_MODEL = config.LLM_MODEL
LLM_TIMEOUT = config.LLM_TIMEOUT
LLM_MAX_TOKENS = config.LLM_MAX_TOKENS
LLM_EXEMPLARS = config.LLM_EXEMPLARS
LLM_CONSTRAINED = config.LLM_CONSTRAINED
LLM_API_MODE = config.LLM_API_MODE
LLM_CLEAN_EVIDENCE = config.LLM_CLEAN_EVIDENCE
EVIDENCE_FETCH_ENABLED = config.EVIDENCE_FETCH_ENABLED
EVIDENCE_DYNAMIC_HOSTS = config.EVIDENCE_DYNAMIC_HOSTS
EVIDENCE_ADVISORY_PAGES = config.EVIDENCE_ADVISORY_PAGES
EVIDENCE_MAX_LINKS = config.EVIDENCE_MAX_LINKS
NVD_API_KEY = config.NVD_API_KEY
GITHUB_TOKEN = config.GITHUB_TOKEN
DIAGNOSIS_REPORT_ENABLED = config.DIAGNOSIS_REPORT_ENABLED
DIAGNOSIS_DIR = Path(config.DIAGNOSIS_DIR)
CONSOLE_ROUND_ECHO = config.CONSOLE_ROUND_ECHO
FEEDBACK_ON_VIOLATION = config.FEEDBACK_ON_VIOLATION
FEEDBACK_HISTORY_ROUNDS = config.FEEDBACK_HISTORY_ROUNDS
EVIDENCE_INCLUDE_CWE = config.EVIDENCE_INCLUDE_CWE
EVIDENCE_INCLUDE_CVSS = config.EVIDENCE_INCLUDE_CVSS
EVIDENCE_INCLUDE_CPE = config.EVIDENCE_INCLUDE_CPE
LLM_REQUIRE_CODE_WITH_BUG = config.LLM_REQUIRE_CODE_WITH_BUG
LLM_REQUIRE_CODE_FIXED = config.LLM_REQUIRE_CODE_FIXED
FEEDBACK_GATE_ENABLED = config.FEEDBACK_GATE_ENABLED
FEEDBACK_MAX_ROUNDS = config.FEEDBACK_MAX_ROUNDS
EXEMPLARS_SEND_VERIFIED = config.EXEMPLARS_SEND_VERIFIED
EXEMPLARS_SEND_PROVISIONAL = config.EXEMPLARS_SEND_PROVISIONAL
EXEMPLARS_SEND_SME_APPROVED = config.EXEMPLARS_SEND_SME_APPROVED
CATALOGUE_STATUS_FIELD = config.CATALOGUE_STATUS_FIELD
PROMPT_CHAR_BUDGET = config.PROMPT_CHAR_BUDGET
EXEMPLARS_MAX_PER_REQUEST = config.EXEMPLARS_MAX_PER_REQUEST
VERIFY_STRICT = config.VERIFY_STRICT
CATALOGUE_PATH = Path(config.CATALOGUE_PATH)
RDF_DIR = Path(config.RDF_DIR)
REJECT_LOG = Path(config.REJECT_LOG)
# the BF chain schema (closed vocabulary as enums), built once at import
CHAIN_SCHEMA = build_chain_schema()

BF = Namespace("https://example.org/bf#")
BFV = Namespace("https://example.org/bf/vocab#")
CVE = Namespace("https://example.org/bf/cve#")

from contextlib import asynccontextmanager

# ---- in-process store (B3-A): load once at startup --------------------
STORE = Graph()
SHAPES = Graph()
# cve id -> raw catalogue record (evidence + verified chain for exemplars)
CATALOGUE: dict = {}


def _load_catalogue():
    """Load the 42-CVE catalogue if present. Non-fatal: generation can still
    run on supplied evidence, and the reference menu reads the graph, so a
    missing catalogue only disables catalogue-sourced evidence and exemplars."""
    global CATALOGUE
    if CATALOGUE:
        return
    try:
        with open(CATALOGUE_PATH, "r", encoding="utf-8") as fh:
            CATALOGUE = _json.load(fh)
    except (OSError, ValueError):
        CATALOGUE = {}


def _load_store():
    # Open the files explicitly and parse from the handle. Passing a Path to
    # rdflib.parse() makes it treat a Windows drive letter (C:) as a URL
    # scheme, raising "unknown url type: c". Parsing a file object avoids all
    # path-as-URL guessing and is robust to brackets/spaces in the path.
    if len(STORE) == 0:
        with open(RDF_DIR / "cve2bf.ttl", "r", encoding="utf-8") as fh:
            STORE.parse(fh, format="turtle",
                        publicID="https://example.org/bf/")
    if len(SHAPES) == 0:
        with open(RDF_DIR / "shapes_bf.ttl", "r", encoding="utf-8") as fh:
            SHAPES.parse(fh, format="turtle",
                         publicID="https://example.org/bf/")


@asynccontextmanager
async def lifespan(app: FastAPI):
    _load_store()
    _load_catalogue()
    # record the effective configuration at every launch and reload
    journey.log_event(None, "startup_config", **config.as_dict())
    yield


app = FastAPI(title="CVE-to-BF Knowledge Graph Explorer", lifespan=lifespan)
app.include_router(slots_router)
app.include_router(chains_router)
app.include_router(fill_router)
app.include_router(manual_router)
app.include_router(glossary_router)
app.include_router(empirical_router)

# static assets of the single-page frontend (view layer)
app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")


# ---- helpers ----------------------------------------------------------
def local(uri) -> str:
    s = str(uri)
    for sep in ("#", "/"):
        if sep in s:
            s = s.rsplit(sep, 1)[-1]
    return s


def concept_label(uri) -> str:
    lbl = STORE.value(uri, rdflib.namespace.SKOS.prefLabel)
    return str(lbl) if lbl else local(uri)


def chain_for(cve_id: str) -> dict:
    cve_uri = CVE[cve_id]
    if (cve_uri, RDF.type, BF.CVE) not in STORE:
        raise HTTPException(404, f"CVE not in graph: {cve_id}")
    # weaknesses ordered by step
    ws = []
    for w in STORE.objects(cve_uri, BF.hasWeakness):
        step = STORE.value(w, BF.step)
        ws.append((int(step) if step is not None else 0, w))
    ws.sort()
    weaknesses = []
    for step, w in ws:
        cause = STORE.value(w, BF.hasCause)
        op = STORE.value(w, BF.hasOperation)
        cons = STORE.value(w, BF.hasConsequence)
        wcls = STORE.value(w, BF.ofClass)
        is_final = STORE.value(w, BF.isFinal)
        # subtext fields, read back from the catalogue-derived instance graph
        cause_kind = STORE.value(w, BF.causeKind)
        cause_loc = STORE.value(w, BF.causeLocation)
        op_operand = STORE.value(w, BF.operationOperand)
        weaknesses.append({
            "step": step,
            "class": concept_label(wcls) if wcls else None,
            "cause": concept_label(cause) if cause else None,
            "cause_kind": str(cause_kind) if cause_kind else "",
            "cause_location": str(cause_loc) if cause_loc else "",
            "operation": concept_label(op) if op else None,
            "operation_operand": str(op_operand) if op_operand else "",
            "consequence": concept_label(cons) if cons else None,
            "is_final": bool(is_final.toPython()) if is_final is not None
            else False,
            "provenance": str(STORE.value(w, BF.weaknessProvenance) or ""),
        })
    failures = []
    for f in STORE.objects(cve_uri, BF.enablesFailure):
        fc = STORE.value(f, BF.failureClass)
        failures.append({
            "class": concept_label(fc) if fc else None,
            "property_lost": str(STORE.value(f, BF.propertyLost) or ""),
        })
    return {
        "cve": cve_id,
        "chain_provenance": str(STORE.value(cve_uri, BF.chainProvenance) or ""),
        "chain_order": " -> ".join(w["class"] for w in weaknesses
                                   if w["class"]),
        "weaknesses": weaknesses,
        "failures": failures,
    }


def chain_to_graph(chain: dict) -> dict:
    """Render a chain dict as nodes/edges for the JS front end."""
    nodes, edges = [], []
    cid = chain["cve"]
    nodes.append({"id": cid, "label": cid, "group": "cve"})
    prev = None
    for w in chain["weaknesses"]:
        wid = f"{cid}#s{w['step']}"
        lbl = (f"{w['class']}\n({w['cause']}, {w['operation']})"
               f"\n-> {w['consequence']}")
        nodes.append({"id": wid, "label": lbl,
                      "group": "sink" if w["is_final"] else "weakness"})
        edges.append({"from": cid, "to": wid, "label": f"step {w['step']}",
                      "dashed": True})
        if prev:
            edges.append({"from": prev, "to": wid, "label": "next"})
        prev = wid
    for f in chain["failures"]:
        fid = f"{cid}!{f['class']}"
        nodes.append({"id": fid, "label": f["class"], "group": "failure"})
        if prev:
            edges.append({"from": prev, "to": fid, "label": "enables"})
    return {"nodes": nodes, "edges": edges}


# ---- catalogue helpers: evidence and exemplars for the prompt ---------
def flatten_catalogue_chain(rec: dict) -> dict:
    """Project a nested catalogue record onto the flat verifier schema.

    The catalogue stores cause/operation/consequence as objects with a 'value'
    field; the verifier and the prompt schema want flat strings. This is the
    deterministic projection used for exemplars and for any catalogue-sourced
    reference chain."""
    ws = []
    for w in rec.get("weaknesses", []):
        cause = w.get("cause", {})
        op = w.get("operation", {})
        cons = w.get("consequence", {})
        _cau = cause.get("value") if isinstance(cause, dict) else cause
        _op = op.get("value") if isinstance(op, dict) else op
        _con = cons.get("value") if isinstance(cons, dict) else cons
        ws.append({
            "step": w.get("step"),
            "class": w.get("class"),
            # the projection speaks SP 800-231 (2024): catalogue spelling
            # variants are canonicalized here so exemplars, references, and
            # RDF all use the exact taxa the schema enums and verifier know;
            # the raw catalogue record is untouched
            "cause": V.canonicalize(_cau) if _cau else _cau,
            "operation": V.canonicalize(_op) if _op else _op,
            "consequence": V.canonicalize(_con) if _con else _con,
            "is_final": bool(cons.get("is_final"))
            if isinstance(cons, dict) else False,
        })
    failures = [{"class": f.get("class")} for f in rec.get("failure", [])]
    return {"cve": rec.get("cve"), "weaknesses": ws, "failures": failures}


def compact_evidence_for(cve_id: str) -> str:
    """A short evidence string for an exemplar. Empty in clean mode, so an
    exemplar never shows the answer chain in prose (the catalogue's
    generated_description restates the chain). In fetch mode a future refinement
    can substitute the exemplar's fetched advisory here."""
    if LLM_CLEAN_EVIDENCE:
        return ""
    rec = CATALOGUE.get(cve_id) or {}
    return rec.get("generated_description") or rec.get("readable") or ""


def _clean_catalogue_base(rec: dict):
    """Non-contaminating catalogue evidence: the fix-commit URLs as fetch
    targets and the code file locations as where-hints. Nothing that spells the
    answer chain. Returns (base_dict, fetch_urls)."""
    links = rec.get("evidence_links") or {}
    if isinstance(links, dict):
        urls = [u for u in links.values() if isinstance(u, str)]
        locs = list(links.keys())
    elif isinstance(links, list):
        urls = [u for u in links if isinstance(u, str)]
        locs = []
    else:
        urls, locs = [], []
    base = {}
    if locs:
        base["code_locations"] = locs
    return base, urls


def evidence_for(cve_id: str, req=None, rid=None):
    """Evidence for the target CVE, resolved AT THE BEGINNING of the request.

    Supplied evidence wins (the caller's responsibility). Otherwise, in clean
    mode (default) the catalogue's answer-encoding fields are NEVER used; the
    clean evidence is the NVD advisory, the referenced advisory pages, and the
    fix code, fetched up front through the per-CVE bundle store (fetched once,
    persisted for every model request-response for the same CVE). Whatever
    cannot be fetched is recorded in fetch_failures and stated to the model as
    an explicit limitation in the prompt. When fetching is disabled entirely,
    the prompt states that limitation too (fetch_note). In non-clean mode the
    older catalogue fields are returned, for comparison only (contaminated)."""
    if req is not None and getattr(req, "evidence", None):
        return req.evidence
    rec = CATALOGUE.get(cve_id)

    if not LLM_CLEAN_EVIDENCE:
        # legacy behavior: answer-encoding fields (contaminated, for comparison)
        if rec:
            keys = ("generated_description", "chain_links_raw", "definitions",
                    "evidence_links", "source_url")
            ev = {k: rec[k] for k in keys if rec.get(k)}
            if ev:
                return ev
        if req is not None and getattr(req, "description", None):
            return {"description": req.description}
        return None

    # clean mode
    base, urls = ({}, [])
    if rec:
        base, urls = _clean_catalogue_base(rec)
    if req is not None and getattr(req, "description", None):
        base.setdefault("description", req.description)

    log_cb = ((lambda stage, **kw: journey.log_event(rid, stage, **kw))
              if rid else None)
    if EVIDENCE_FETCH_ENABLED:
        bundle, from_store = evidence_mod.get_bundle(
            cve_id, base, urls, nvd_key=NVD_API_KEY, gh_token=GITHUB_TOKEN,
            max_links=EVIDENCE_MAX_LINKS,
            advisory_pages=EVIDENCE_ADVISORY_PAGES,
            dynamic_hosts=EVIDENCE_DYNAMIC_HOSTS, log=log_cb)
        if rid:
            journey.log_event(
                rid, "evidence_bundle", cve=cve_id, from_store=from_store,
                keys=sorted(bundle.keys()),
                n_fetch_failures=len(bundle.get("fetch_failures") or []))
        return bundle or None
    # fetching disabled: the model is told this limitation explicitly
    base = evidence_mod.strip_contamination(base)
    base["fetch_note"] = (
        "Live evidence fetching is disabled. The referenced advisory pages "
        "and the fix code could not be retrieved; only the identifiers and "
        "file-location hints above are available.")
    return base or None


def pick_exemplars(target_cve: str, k: int = 1) -> List[dict]:
    """Up to k verified, verifier-conforming catalogue chains, excluding the
    target so an exemplar never leaks the answer. Deterministic (sorted)."""
    out = []
    for cid in sorted(CATALOGUE):
        if cid == target_cve:
            continue
        chain = flatten_catalogue_chain(CATALOGUE[cid])
        try:
            if verify_chain(chain).conforms:
                out.append({"cve": cid,
                            "evidence": compact_evidence_for(cid),
                            "chain": chain})
        except Exception:
            continue
        if len(out) >= k:
            break
    return out


# ---- API (A4-B) -------------------------------------------------------
@app.get("/cves")
def list_cves():
    out = []
    for c in STORE.subjects(RDF.type, BF.CVE):
        cid = local(c)
        if cid.startswith("CVE-9999"):  # skip any injected test nodes
            continue
        prov = STORE.value(c, BF.chainProvenance)
        n_w = len(list(STORE.objects(c, BF.hasWeakness)))
        out.append({"cve": cid, "chain_provenance": str(prov or ""),
                    "weaknesses": n_w})
    out.sort(key=lambda r: r["cve"])
    return {"count": len(out), "cves": out}


@app.get("/chain/{cve_id}")
def get_chain(cve_id: str):
    # REFERENCE MENU: the published, NIST-verified chain replayed from the
    # graph. No model, no gate, since it is already verified.
    c = chain_for(cve_id)
    c["menu"] = "reference"
    c["source"] = "NIST-verified reference chain (replayed from graph)"
    return c


@app.get("/graph/{cve_id}")
def get_graph(cve_id: str):
    return chain_to_graph(chain_for(cve_id))


@app.get("/node/{value}")
def node_neighbourhood(value: str):
    """Every weakness across all CVEs that uses a given vocabulary value
    (for example 'Read' or 'BufferOverRead'), the cross-CVE view that the
    axis-resolved graph makes possible."""
    concept = BFV[value]
    hits = []
    for prop in (BF.hasCause, BF.hasOperation, BF.hasConsequence, BF.ofClass):
        for w in STORE.subjects(prop, concept):
            cve_uri = STORE.value(predicate=BF.hasWeakness, object=w)
            hits.append({"cve": local(cve_uri) if cve_uri else None,
                         "weakness": local(w),
                         "role": local(prop)})
    return {"value": value, "label": concept_label(concept),
            "used_by": hits, "count": len(hits)}


@app.get("/sparql")
def sparql(q: str):
    try:
        rows = STORE.query(q)
    except Exception as exc:
        raise HTTPException(400, f"SPARQL error: {exc}")
    return JSONResponse([{str(v): str(row[v]) for v in rows.vars}
                         for row in rows])


# ---- phase-two seam (P5-A): stubbed agent + validation ----------------
class GenerateRequest(BaseModel):
    cve: str
    description: Optional[str] = None
    # optional caller-supplied evidence (dict or string); when present it wins
    # over the catalogue, e.g. for a CVE outside the curated 42
    evidence: Optional[Any] = None


def _chain_to_rdf(chain: dict) -> Graph:
    """Turn a generated chain dict into instance triples for SHACL checking."""
    g = Graph()
    cid = chain["cve"]
    cve_uri = CVE[cid]
    g.add((cve_uri, RDF.type, BF.CVE))
    prev = None
    for w in chain["weaknesses"]:
        w_uri = CVE[f"{cid}_gen_step{w['step']}"]
        g.add((w_uri, RDF.type, BF.Weakness))
        if w.get("cause"):
            g.add((w_uri, BF.hasCause, BFV[w["cause"].replace(" ", "")]))
        if w.get("operation"):
            g.add((w_uri, BF.hasOperation, BFV[w["operation"].replace(" ", "")]))
        if w.get("consequence"):
            g.add((w_uri, BF.hasConsequence,
                   BFV[w["consequence"].replace(" ", "")]))
        g.add((w_uri, BF.isFinal,
               Literal(bool(w.get("is_final")), datatype=XSD.boolean)))
        g.add((cve_uri, BF.hasWeakness, w_uri))
        prev = w_uri
    for f in chain.get("failures", []):
        f_uri = CVE[f"{cid}_gen_f_{f['class']}"]
        g.add((f_uri, RDF.type, BF.Failure))
        g.add((cve_uri, BF.enablesFailure, f_uri))
    return g


def _log_reject(chain: dict, result) -> None:
    """Append one JSON object per rejected chain (paper result for SME grading)."""
    try:
        with open(REJECT_LOG, "a", encoding="utf-8") as fh:
            fh.write(_json.dumps({
                "cve": chain.get("cve"),
                "source": chain.get("_source"),
                "verify_conforms": chain.get("verify_conforms"),
                "shacl_conforms": chain.get("shacl_conforms"),
                "errors": [v.message for v in result.errors],
                "coerce_notes": chain.get("coerce_notes", []),
            }) + "\n")
    except OSError:
        pass


def run_gate(chain: dict) -> dict:
    """The NEUROSYMBOLIC GATE (N1-A: verify-after-generate), unchanged in logic.

    Two layers. (1) The three-tier verifier checks vocabulary legality,
    structural validity, and BF semantic consistency (orthogonality, the
    within-weakness matrix, and the between-weakness Table R6 rule) against the
    authoritative SP 800-231 vocabulary. (2) The SHACL gate independently checks
    the RDF shape constraints. A chain is ACCEPTED only if it has no verifier
    errors and SHACL conforms. Rejections are logged for SME grading."""
    result = verify_chain(chain, strict=VERIFY_STRICT)
    chain["verify_conforms"] = result.conforms
    chain["verify_violations"] = [
        {"tier": v.tier, "severity": v.severity, "location": v.location,
         "message": v.message, "basis": v.basis} for v in result.violations]

    data = _chain_to_rdf(chain)
    shacl_conforms, _, report = shacl_validate(
        data, shacl_graph=SHAPES, inference="rdfs", advanced=True)
    chain["shacl_conforms"] = bool(shacl_conforms)
    if not shacl_conforms:
        chain["shacl_report"] = report[:1500]

    chain["accepted"] = result.conforms and bool(shacl_conforms)
    if not chain["accepted"]:
        _log_reject(chain, result)
    return chain


def _llm_failure(cve: str, exc: LLMError, request_id=None) -> dict:
    """Structured accepted:false response for a model call that could not run.
    Logged to the reject file and the journey log; never a 500."""
    failed = {
        "cve": cve,
        "chain_order": "sTODO_AGENT-OUTPUT",
        "weaknesses": [],
        "failures": [],
        "accepted": False,
        "verify_conforms": False,
        "shacl_conforms": False,
        "_source": f"model: {LLM_MODEL} (vLLM /v1/completions)",
        "error_reason": exc.reason,
        "error_detail": str(exc)[:300],
        "coerce_notes": [f"llm call failed: {exc.reason}"],
        "request_id": request_id,
    }
    journey.log_event(request_id, "llm_error",
                      reason=exc.reason, detail=str(exc)[:500])
    try:
        with open(REJECT_LOG, "a", encoding="utf-8") as fh:
            fh.write(_json.dumps({
                "cve": cve, "source": failed["_source"],
                "reason": exc.reason, "detail": str(exc)[:300]}) + "\n")
    except OSError:
        pass
    return failed


# ---- chain provenance, comparison, exemplar pools, batching -----------
def chain_status_of(rec: dict) -> str:
    """A catalogue record's chain provenance: verified, provisional, or
    sme_approved. Primary source: the record field named by
    CATALOGUE_STATUS_FIELD (values normalized by keyword). Fallback heuristic
    (assumption, stated): a source_url on samate.nist.gov marks a published
    NIST chain (verified); anything else is provisional. sme_approved is only
    assigned by an explicit field value (the SME accept-log workflow that
    would set it automatically is designed but not yet built)."""
    v = str((rec or {}).get(CATALOGUE_STATUS_FIELD) or "").strip().lower()
    if v:
        if "sme" in v or "approved" in v:
            return "sme_approved"
        if "verif" in v or "nist" in v or "published" in v:
            return "verified"
        if ("provisional" in v or "pending" in v or "reviewer" in v
                or "author" in v):
            return "provisional"
    # unified-catalogue provenance structure: the chain is verified only when
    # the record says the whole chain is verified AND every weakness carries
    # provenance "verified" (a single provisional triple demotes the chain).
    rec = rec or {}
    tp = ((rec.get("provenance_detail") or {}).get("triple_provenance") or {})
    ws = rec.get("weaknesses") or []
    if (str(tp.get("chain") or "").lower() == "verified" and ws
            and all(str(w.get("provenance") or "").lower() == "verified"
                    for w in ws)):
        return "verified"
    src = str(rec.get("source_url") or "")
    if "samate.nist.gov" in src or "pages.nist.gov" in src:
        return "verified"
    return "provisional"


def reference_chain_for(cve: str):
    """(reference chain, status) for a CVE, or (None, None) when the catalogue
    has no record. The reference is the flattened catalogue chain, whatever
    its provenance; the status tells the report which kind it is."""
    rec = CATALOGUE.get(cve)
    if not rec:
        return None, None
    try:
        return flatten_catalogue_chain(rec), chain_status_of(rec)
    except Exception:
        return None, None


def compare_chains(gen: dict, ref: dict) -> List[str]:
    """Mismatch LOCATIONS between a generated chain and the reference: chain
    length (direction only), step k axis names, and the failure classes. The
    expected values are never included, so feedback tells the model where it
    is wrong, not what to write."""
    mm: List[str] = []
    gw = gen.get("weaknesses") or []
    rw = ref.get("weaknesses") or []
    if len(gw) != len(rw):
        mm.append(f"chain length: your chain has {len(gw)} weaknesses; the "
                  f"reference has {'more' if len(rw) > len(gw) else 'fewer'}")
    for i in range(min(len(gw), len(rw))):
        for axis in ("class", "cause", "operation", "consequence"):
            # canonicalize both sides so a spelling variant of the same
            # SP 800-231 taxon (a legacy alias or a parenthetical qualifier)
            # never counts as a mismatch and never drives a feedback round
            a = V.canonicalize(str(gw[i].get(axis) or "").strip())
            b = V.canonicalize(str(rw[i].get(axis) or "").strip())
            if a != b:
                mm.append(f"step {i + 1} {axis}")
        if bool(gw[i].get("is_final")) != bool(rw[i].get("is_final")):
            mm.append(f"step {i + 1} is_final")
    gf = sorted(str(f.get("class") or "") for f in gen.get("failures") or [])
    rf = sorted(str(f.get("class") or "") for f in ref.get("failures") or [])
    if gf != rf:
        mm.append("failure classes")
    return mm


def exemplar_pool(target_cve: str) -> List[dict]:
    """The exemplar chains sent to the model, honoring the per-status
    (EXEMPLARS_SEND_VERIFIED / _PROVISIONAL / _SME_APPROVED). When any key is
    true, the pool is ALL catalogue chains whose status is enabled, always
    excluding the target CVE's own chain, deterministic (sorted). When all
    three are false, the legacy behavior applies (LLM_EXEMPLARS status-blind
    exemplars)."""
    enabled = set()
    if EXEMPLARS_SEND_VERIFIED:
        enabled.add("verified")
    if EXEMPLARS_SEND_PROVISIONAL:
        enabled.add("provisional")
    if EXEMPLARS_SEND_SME_APPROVED:
        enabled.add("sme_approved")
    if not enabled:
        return pick_exemplars(target_cve, LLM_EXEMPLARS)
    out = []
    for cid in sorted(CATALOGUE):
        if cid == target_cve:
            continue
        rec = CATALOGUE[cid]
        status = chain_status_of(rec)
        if status not in enabled:
            continue
        try:
            chain = flatten_catalogue_chain(rec)
            if verify_chain(chain).conforms:
                out.append({"cve": cid, "evidence": compact_evidence_for(cid),
                            "chain": chain, "status": status})
        except Exception:
            continue
    return out


def _batch_exemplars(cve: str, evidence, pool: List[dict]) -> List[List[dict]]:
    """Split the exemplar pool into batches whose prompts fit the budget.

    vLLM completions is stateless, so a long list cannot be streamed across a
    conversation; each request must be self-contained. When the full pool fits
    PROMPT_CHAR_BUDGET (the deployed models carry a 262144-token context, so
    it usually does), there is one batch. Otherwise the pool is split greedily
    by rendered size, also honoring EXEMPLARS_MAX_PER_REQUEST, and one
    self-contained request is issued per batch."""
    if not pool:
        return [[]]
    cap = EXEMPLARS_MAX_PER_REQUEST or len(pool)
    base_len = len(build_prompt(cve, evidence, []))
    batches, cur, cur_len = [], [], base_len
    for ex in pool:
        ex_len = len(_json.dumps(ex.get("chain") or {}, ensure_ascii=False)) \
            + len(str(ex.get("evidence") or "")) + 120
        if cur and (cur_len + ex_len > PROMPT_CHAR_BUDGET or len(cur) >= cap):
            batches.append(cur)
            cur, cur_len = [], base_len
        cur.append(ex)
        cur_len += ex_len
    if cur:
        batches.append(cur)
    return batches


def _model_round(rid: str, cve: str, prompt: str, label: str):
    """One self-contained model request-response plus coerce plus gate.
    Returns (chain, None) on a model reply (accepted or not), or (None, exc)
    when the call itself failed. Journey-logs the full request and response.
    The constrained-decoding fallback stays: a rejected schema retries the
    same prompt unconstrained and the result is marked degraded."""
    schema = CHAIN_SCHEMA if LLM_CONSTRAINED else None
    constrained = schema is not None
    _sj = _json.dumps(CHAIN_SCHEMA, sort_keys=True).encode("utf-8")

    def _log_req(is_constrained, retry=False):
        journey.log_event(
            rid, "llm_request", round=label, endpoint=LLM_BASE_URL,
            model=LLM_MODEL, max_tokens=LLM_MAX_TOKENS, temperature=0,
            top_p=1, stop=DEFAULT_STOP, constrained=is_constrained,
            retry=retry, prompt_len=len(prompt),
            prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            response_format=({"type": "json_schema", "name": "bf_chain",
                              "schema_sha256": hashlib.sha256(_sj).hexdigest(),
                              "schema_bytes": len(_sj)}
                             if is_constrained else None))

    dbg: dict = {}
    _log_req(constrained)
    try:
        raw = call_llm(prompt, base_url=LLM_BASE_URL, model=LLM_MODEL,
                       timeout=LLM_TIMEOUT, max_tokens=LLM_MAX_TOKENS,
                       stop=DEFAULT_STOP, json_schema=schema,
                       api_mode=LLM_API_MODE, debug=dbg)
    except (LLMHTTPError, LLMParseError) as exc:
        # A schema the backend rejects (HTTP error) or a constrained reply the
        # app cannot parse both retry once WITHOUT the schema: an unparseable
        # constrained completion is a backend anomaly, and the unconstrained
        # retry recovers the round while the journey log keeps the evidence.
        journey.log_event(rid, "llm_error", round=label, reason=exc.reason,
                          detail=str(exc)[:300],
                          finish_reason=dbg.get("finish_reason"),
                          raw_text=(dbg.get("raw_text") or "")[:2000],
                          will_retry_unconstrained=constrained)
        if not constrained:
            return None, exc
        journey.log_event(rid, "llm_fallback", round=label, reason=exc.reason,
                          detail=str(exc)[:300])
        dbg = {}
        _log_req(False, retry=True)
        try:
            raw = call_llm(prompt, base_url=LLM_BASE_URL, model=LLM_MODEL,
                           timeout=LLM_TIMEOUT, max_tokens=LLM_MAX_TOKENS,
                           stop=DEFAULT_STOP, json_schema=None,
                           api_mode=LLM_API_MODE, debug=dbg)
            constrained = False
        except LLMError as exc2:
            journey.log_event(rid, "llm_error", round=label,
                              reason=exc2.reason, detail=str(exc2)[:300],
                              finish_reason=dbg.get("finish_reason"),
                              raw_text=(dbg.get("raw_text") or "")[:2000],
                              will_retry_unconstrained=False)
            return None, exc2
    except LLMError as exc:
        journey.log_event(rid, "llm_error", round=label, reason=exc.reason,
                          detail=str(exc)[:300],
                          finish_reason=dbg.get("finish_reason"),
                          raw_text=(dbg.get("raw_text") or "")[:2000],
                          will_retry_unconstrained=False)
        return None, exc

    journey.log_event(rid, "llm_response", round=label,
                      latency_ms=dbg.get("latency_ms"),
                      finish_reason=dbg.get("finish_reason"),
                      usage=dbg.get("usage"),
                      response_meta=dbg.get("response_meta"),
                      request_payload_as_sent=dbg.get("request_payload"),
                      raw_text=dbg.get("raw_text"))

    chain = coerce_to_chain(raw, cve, model=LLM_MODEL)
    chain["constrained"] = constrained
    chain["request_id"] = rid
    if not constrained:
        chain["coerce_notes"].append(
            "constrained decoding unavailable; used prompt-only generation")
    journey.log_event(rid, "coerced", round=label,
                      chain_order=chain.get("chain_order"),
                      constrained=constrained,
                      coerce_notes=chain.get("coerce_notes"))
    chain = run_gate(chain)
    journey.log_event(rid, "gate", round=label,
                      verify_conforms=chain.get("verify_conforms"),
                      shacl_conforms=chain.get("shacl_conforms"),
                      accepted=chain.get("accepted"),
                      violations=[v.get("message")
                                  for v in chain.get("verify_violations", [])])
    return chain, None


def _write_diagnosis(rid: str, cve: str, rounds: List[dict], chain: dict,
                     ref: Optional[dict], ref_status: Optional[str],
                     mismatches: Optional[List[str]], evidence) -> Optional[str]:
    """The MAP-DIAGNOSIS-REPORT: one markdown file per completed mapping, in
    DIAGNOSIS_DIR, named with the CVE and the run id (plus the request id so
    two mappings of the same CVE in one run never overwrite). Toggled by
    DIAGNOSIS_REPORT_ENABLED. Never raises."""
    if not DIAGNOSIS_REPORT_ENABLED:
        return None
    try:
        DIAGNOSIS_DIR.mkdir(parents=True, exist_ok=True)
        path = DIAGNOSIS_DIR / (f"MAP-DIAGNOSIS-REPORT_{cve}_"
                                f"{journey.RUN_ID}_{rid}.md")
        L = [f"# MAP-DIAGNOSIS-REPORT: {cve}", ""]
        L.append(f"- run id: `{journey.RUN_ID}`  |  request id: `{rid}`")
        L.append(f"- model: `{LLM_MODEL}`  |  endpoint: `{LLM_BASE_URL}`")
        L.append(f"- constrained decoding: {LLM_CONSTRAINED}  |  strict "
                 f"verifier: {VERIFY_STRICT}")
        L.append("")
        L.append("## Verdict")
        if ref is None:
            L.append("NO REFERENCE: the catalogue has no chain for this CVE, "
                     "so match checking does not apply.")
        elif mismatches is None:
            L.append("NOT COMPARED: no accepted chain was produced (the "
                     "model call failed or was skipped), so match checking "
                     "against the reference did not run.")
        elif not mismatches:
            L.append(f"MATCH: the generated chain matches the {ref_status} "
                     "reference chain on every step, every axis, and the "
                     "failure classes.")
        else:
            L.append(f"NO MATCH against the {ref_status} reference chain. "
                     "Mismatch locations:")
            L += [f"- {m}" for m in mismatches]
        if ref is not None:
            L.append("")
            L.append(f"## Reference chain ({ref_status})")
            L.append("```json")
            L.append(_json.dumps({k: ref.get(k) for k in
                                  ("cve", "weaknesses", "failures")},
                                 indent=1, ensure_ascii=False))
            L.append("```")
        L.append("")
        L.append("## Rounds")
        for r in rounds:
            L.append("")
            L.append(f"### {r['label']}")
            if r.get("error"):
                L.append(f"- model call failed: {r['error']}")
                continue
            d = r.get("detail") or {}
            L.append(f"- chain: `{r.get('chain_order')}`, constrained "
                     f"{r.get('constrained')}"
                     + (f", mismatches vs reference {r['n_mismatch']}"
                        if r.get("n_mismatch") is not None else ""))
            L.append(f"- accepted by gate: {r.get('accepted')}  (verifier "
                     f"{d.get('verify_conforms')}, SHACL "
                     f"{d.get('shacl_conforms')})")
            vio_r = d.get("verify_violations") or []
            if vio_r:
                L.append("- gate violations:")
                L += [f"  - [{v.get('severity')}] {v.get('location')}: "
                      f"{v.get('message')}" for v in vio_r]
            pp_r = d.get("parse_problems") or []
            if pp_r:
                L.append("- unparsed values (raw, not sent as markers):")
                L += [f"  - {p.get('location')} {p.get('axis')}: "
                      f"{('wrote ' + repr(p.get('raw'))) if p.get('raw') else 'missing'}"
                      for p in pp_r]
            if d.get("weaknesses") is not None:
                L.append("```json")
                L.append(_json.dumps({k: d.get(k) for k in
                                      ("cve", "weaknesses", "failures")},
                                     indent=1, ensure_ascii=False))
                L.append("```")
        L.append("")
        L.append("## Final generated chain")
        L.append(f"- chain: `{chain.get('chain_order')}`")
        L.append(f"- accepted by gate: {chain.get('accepted')}  (verifier "
                 f"{chain.get('verify_conforms')}, SHACL "
                 f"{chain.get('shacl_conforms')})")
        vio = chain.get("verify_violations") or []
        if vio:
            L.append("- gate violations:")
            L += [f"  - [{v.get('severity')}] {v.get('location')}: "
                  f"{v.get('message')}" for v in vio]
        L.append("")
        L.append("```json")
        L.append(_json.dumps({k: chain.get(k) for k in
                              ("cve", "weaknesses", "failures")},
                             indent=1, ensure_ascii=False))
        L.append("```")
        L.append("")
        L.append("## Evidence")
        _META = {"fetch_failures", "fetch_attempts", "fetch_note"}
        if isinstance(evidence, dict):
            sent = [k for k in evidence if k not in _META and evidence[k]]
            L.append("### Sent to the model")
            L += ([f"- {k}" for k in sorted(sent)] or ["- (none)"])

            L.append("### Not sent (disabled by configuration)")
            disabled = []
            if not EVIDENCE_INCLUDE_CWE:
                disabled.append("cwe_mappings (EVIDENCE_INCLUDE_CWE=false)")
            if not EVIDENCE_INCLUDE_CVSS:
                disabled.append("cvss (EVIDENCE_INCLUDE_CVSS=false)")
            if not EVIDENCE_INCLUDE_CPE:
                disabled.append("affected_products (EVIDENCE_INCLUDE_CPE=false)")
            if not EVIDENCE_FETCH_ENABLED:
                disabled.append("advisory pages and fix code "
                                "(EVIDENCE_FETCH_ENABLED=false)")
            if EVIDENCE_FETCH_ENABLED and EVIDENCE_ADVISORY_PAGES == 0:
                disabled.append("advisory pages (EVIDENCE_ADVISORY_PAGES=0)")
            L += ([f"- {d}" for d in disabled] or ["- (none)"])

            L.append("### Not sent (fetch failure)")
            fails = evidence.get("fetch_failures") or []
            L += ([f"- {f.get('url', '(unknown)')} "
                   f"({f.get('reason', 'fetch_error')})" for f in fails]
                  or ["- (none)"])
            L.append(f"- fetch failures stated to the model: {len(fails)}")

            L.append("### External URLs attempted (fetched once per request, "
                     "shared by all rounds)")
            att = evidence.get("fetch_attempts") or []
            L += ([f"- [{'OK' if a.get('ok') else 'FAIL'}] "
                   f"{a.get('source')}: {a.get('url')}"
                   + ("" if a.get("ok") else f" ({a.get('reason')})")
                   for a in att] or ["- (none attempted)"])
        else:
            L.append(f"- evidence: {'(none)' if evidence is None else 'text'}")
        path.write_text("\n".join(L), encoding="utf-8")
        journey.log_event(rid, "diagnosis_written", path=str(path))
        return str(path)
    except Exception as exc:  # noqa: BLE001
        journey.log_event(rid, "diagnosis_error", detail=str(exc)[:200])
        return None


def _echo_round(cve: str, label: str, cand: Optional[dict],
                err: Optional[str] = None) -> None:
    """One console line per model round: the gate verdict of what came back
    (CONSOLE_ROUND_ECHO). Operator-facing only; never sent to the model."""
    if not CONSOLE_ROUND_ECHO:
        return
    print("  " + "." * 60)   # separate each round of output
    if err:
        print(f"  [{cve}] {label}: model call failed ({err})")
        return
    first = ""
    for v in cand.get("verify_violations") or []:
        if v.get("severity") == "error":
            first = ("; first error: " + str(v.get("message")))[:140]
            break
    n_pp = len(cand.get("parse_problems") or [])
    pp = f"  unparsed values {n_pp}" if n_pp else ""
    print(f"  [{cve}] {label}: chain {cand.get('chain_order')}  "
          f"verifier {cand.get('verify_conforms')}  "
          f"SHACL {cand.get('shacl_conforms')}  "
          f"accepted {cand.get('accepted')}{pp}{first}")


def _attempt_history(rounds: List[dict]) -> List[dict]:
    """Compact record of every model attempt so far (batch and feedback), for
    embedding as the request-response trajectory in later feedback prompts:
    each attempt's chain order and why it was rejected. sTODO_-quoting verifier
    messages are dropped (unparsed values are summarized as a count instead),
    so no internal marker is forwarded to the model."""
    hist = []
    for r in rounds:
        if r.get("error"):
            hist.append({"label": r["label"], "order": "(no chain returned)",
                         "issues": [f"model call failed: {r['error']}"]})
            continue
        d = r.get("detail") or {}
        issues = [str(v.get("message"))
                  for v in (d.get("verify_violations") or [])
                  if v.get("severity") == "error"
                  and "sTODO_" not in str(v.get("message", ""))]
        npp = len(d.get("parse_problems") or [])
        if npp:
            issues.append(f"unparsed values: {npp}")
        if r.get("n_mismatch"):
            issues.append(f"reference-mismatch locations: {r['n_mismatch']}")
        if not issues and not r.get("accepted"):
            issues.append("rejected by the gate")
        hist.append({"label": r["label"],
                     "order": r.get("chain_order") or "(none)",
                     "issues": issues})
    return hist


def _round_detail(cand: dict) -> dict:
    """The per-round snapshot kept for the MAP-DIAGNOSIS-REPORT."""
    return {k: cand.get(k) for k in
            ("cve", "weaknesses", "failures", "verify_conforms",
             "shacl_conforms", "verify_violations", "parse_problems")}


def _missing_required_evidence(evidence) -> List[str]:
    """The enabled-but-unmet evidence requirements. 'Code with the bug' is
    carried by a fix patch (patch_diff: its removed lines ARE the buggy
    code); no other fetched artifact carries pre-fix code today. 'Fixed
    code' is carried by a patch (its added lines) or a raw source file at
    the fixed revision (source_file)."""
    keys = set(evidence.keys()) if isinstance(evidence, dict) else set()
    missing = []
    if LLM_REQUIRE_CODE_WITH_BUG and "patch_diff" not in keys:
        missing.append("code_with_bug (needs patch_diff)")
    if LLM_REQUIRE_CODE_FIXED and not ({"patch_diff", "source_file"} & keys):
        missing.append("code_fixed (needs patch_diff or source_file)")
    return missing


def _evidence_code_flags(evidence):
    """(code_with_bug, code_fixed) availability for this CVE's evidence.
    Buggy code is carried by a fix patch (its removed lines); fixed code by a
    patch (added lines) or a raw source file at the fixed revision."""
    keys = set(evidence.keys()) if isinstance(evidence, dict) else set()
    return ("patch_diff" in keys,
            bool({"patch_diff", "source_file"} & keys))


def generate_for(cve: str, req: Optional[GenerateRequest] = None) -> dict:
    """The mapping engine: evidence resolved AT THE BEGINNING (per-CVE
    persistent bundle), exemplar pool by provenance keys, prompt batching when
    the pool exceeds the budget (one self-contained request per batch, first
    gate-accepted wins), then the optional FEEDBACK GATE: when enabled and the
    CVE has a reference chain, mismatch LOCATIONS are sent back to the model,
    up to FEEDBACK_MAX_ROUNDS follow-ups, stopping early on an exact match.
    Every stage of every round is journey-logged, and a MAP-DIAGNOSIS-REPORT
    file is written when enabled. A model failure returns a structured
    accepted:false, never a 500."""
    rid = journey.new_request_id()
    journey.log_event(rid, "request_received", cve=cve,
                      supplied_evidence=bool(req and getattr(req, "evidence",
                                                             None)),
                      supplied_description=bool(req and getattr(
                          req, "description", None)))

    evidence = evidence_for(cve, req, rid)
    ev_keys = list(evidence.keys()) if isinstance(evidence, dict) else (
        "text" if isinstance(evidence, str) else None)
    journey.log_event(rid, "evidence_resolved",
                      clean_mode=LLM_CLEAN_EVIDENCE,
                      fetch_enabled=EVIDENCE_FETCH_ENABLED,
                      has_evidence=evidence is not None, evidence_keys=ev_keys,
                      evidence_len=len(_json.dumps(evidence, default=str))
                      if evidence is not None else 0)

    missing = _missing_required_evidence(evidence)
    if missing:
        journey.log_event(rid, "llm_skipped",
                          reason="required_evidence_missing", missing=missing)
        if CONSOLE_ROUND_ECHO:
            print(f"  [{cve}] skipped: required evidence missing "
                  f"({'; '.join(missing)})")
        skipped = {
            "cve": cve, "chain_order": "sTODO_AGENT-OUTPUT",
            "weaknesses": [], "failures": [],
            "accepted": False, "verify_conforms": False,
            "shacl_conforms": False,
            "_source": f"model: {LLM_MODEL} (vLLM /v1/completions)",
            "error_reason": "required_evidence_missing",
            "error_detail": "; ".join(missing),
            "coerce_notes": [f"llm not called: {m}" for m in missing],
            "request_id": rid,
        }
        _cb, _cf = _evidence_code_flags(evidence)
        skipped["evidence_code_with_bug"] = _cb
        skipped["evidence_code_fixed"] = _cf
        _write_diagnosis(rid, cve, [], skipped, *reference_chain_for(cve),
                         None, evidence)
        return skipped

    pool = exemplar_pool(cve)
    batches = _batch_exemplars(cve, evidence, pool)
    journey.log_event(rid, "exemplars_selected",
                      exemplars=[e.get("cve") for e in pool],
                      statuses=[e.get("status") for e in pool],
                      n_batches=len(batches),
                      keys={"verified": EXEMPLARS_SEND_VERIFIED,
                            "provisional": EXEMPLARS_SEND_PROVISIONAL,
                            "sme_approved": EXEMPLARS_SEND_SME_APPROVED})

    rounds: List[dict] = []
    chain, base_prompt, last_exc = None, None, None
    for bi, batch in enumerate(batches, start=1):
        label = f"batch {bi}/{len(batches)}"
        prompt = build_prompt(cve, evidence, batch)
        journey.log_event(rid, "prompt_built", round=label,
                          prompt_len=len(prompt),
                          constrained=LLM_CONSTRAINED, prompt=prompt)
        cand, exc = _model_round(rid, cve, prompt, label)
        if exc is not None:
            last_exc = exc
            rounds.append({"label": label, "error": exc.reason})
            _echo_round(cve, label, None, err=exc.reason)
            continue
        rounds.append({"label": label, "chain_order": cand.get("chain_order"),
                       "accepted": cand.get("accepted"),
                       "constrained": cand.get("constrained"),
                       "detail": _round_detail(cand)})
        _echo_round(cve, label, cand)
        if chain is None or (cand.get("accepted")
                             and not chain.get("accepted")):
            chain, base_prompt = cand, prompt
        if cand.get("accepted"):
            break
    if chain is None:
        failed = _llm_failure(cve, last_exc, rid)
        _write_diagnosis(rid, cve, rounds, failed, *reference_chain_for(cve),
                         None, evidence)
        return failed

    # ---- FEEDBACK GATE ------------------------------------------------
    # Fire on a reference mismatch OR (when FEEDBACK_ON_VIOLATION) on any
    # rejected chain, so the model is told what it got wrong: unparsed values,
    # must-follow rule violations, and reference-mismatch locations.
    ref, ref_status = reference_chain_for(cve)
    mismatches = compare_chains(chain, ref) if ref is not None else None

    def _needs_feedback(ch, mm):
        return bool(mm) or (FEEDBACK_ON_VIOLATION and not ch.get("accepted"))

    if FEEDBACK_GATE_ENABLED and _needs_feedback(chain, mismatches):
        for r in range(1, FEEDBACK_MAX_ROUNDS + 1):
            label = f"feedback {r}/{FEEDBACK_MAX_ROUNDS}"
            journey.log_event(rid, "feedback_round", round=label,
                              mismatch_locations=mismatches,
                              n_violations=len([v for v in
                                  chain.get("verify_violations") or []
                                  if v.get("severity") == "error"]),
                              n_parse_problems=len(
                                  chain.get("parse_problems") or []))
            fprompt = build_feedback_prompt(
                base_prompt, cve, chain, mismatches, r,
                history=_attempt_history(rounds),
                char_budget=PROMPT_CHAR_BUDGET,
                history_rounds=FEEDBACK_HISTORY_ROUNDS)
            journey.log_event(rid, "prompt_built", round=label,
                              prompt_len=len(fprompt),
                              constrained=LLM_CONSTRAINED, prompt=fprompt)
            cand, exc = _model_round(rid, cve, fprompt, label)
            if exc is not None:
                rounds.append({"label": label, "error": exc.reason})
                _echo_round(cve, label, None, err=exc.reason)
                break
            chain = cand
            mismatches = compare_chains(chain, ref) if ref is not None else None
            rounds.append({"label": label,
                           "chain_order": chain.get("chain_order"),
                           "accepted": chain.get("accepted"),
                           "constrained": chain.get("constrained"),
                           "n_mismatch": (len(mismatches)
                                          if mismatches is not None else None),
                           "detail": _round_detail(chain)})
            _echo_round(cve, label, chain)
            if chain.get("accepted") and not mismatches:
                break

    if ref is not None:
        chain["reference_status"] = ref_status
        chain["reference_match"] = not mismatches
        chain["mismatch_locations"] = mismatches
    _cb, _cf = _evidence_code_flags(evidence)
    chain["evidence_code_with_bug"] = _cb
    chain["evidence_code_fixed"] = _cf
    chain["rounds"] = [r["label"] for r in rounds]
    diag = _write_diagnosis(rid, cve, rounds, chain, ref, ref_status,
                            mismatches, evidence)
    if diag:
        chain["diagnosis_report"] = diag
    journey.log_event(rid, "decision", accepted=chain.get("accepted"),
                      chain_order=chain.get("chain_order"),
                      reference_status=ref_status,
                      reference_match=chain.get("reference_match"),
                      n_rounds=len(rounds))
    return chain


@app.post("/generate")
def generate_chain(req: GenerateRequest):
    """GENERATE MENU. Always calls the configured model (config.LLM_MODEL; see
    GET /config), then runs the
    verifier and the SHACL gate. The result is a model proposal pending SME
    review, never a published mapping. The NIST-verified replay is the separate
    reference menu at GET /chain/{cve}."""
    return generate_for(req.cve, req)


@app.get("/rejects")
def list_rejects(limit: int = 200):
    """SME access to the reject log: the chains the gate blocked, with reasons."""
    rows = []
    if REJECT_LOG.exists():
        with open(REJECT_LOG, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(_json.loads(line))
                except ValueError:
                    pass
    return {"count": len(rows), "rejects": rows[-limit:]}


@app.get("/config")
def get_config():
    """The effective configuration (secrets redacted), including how the
    external config file was handled at startup."""
    return config.as_dict()


# ---- front end: the single-page application shell (view layer) -------
# The legacy per-page HTML previously embedded here now lives in
# static/index.html + static/app.js + static/styles.css, aligned with the
# v2 (cve2bf-mitra) GUI. The JSON endpoints above are unchanged.

@app.get("/", response_class=HTMLResponse)
def index():
    return ui_common.spa_page("home", "explorer")
