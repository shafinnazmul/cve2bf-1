#!/usr/bin/env python3
"""LLM filling of empty per-CVE candidate-slots forms (pure logic).

Given a CVE, this module obtains its empty candidate-slots instantiation
(slot_generation.py), builds a constrained fill request from the pinned
registry, sends it to the configured vLLM model through the existing
llm_client transport, and returns the form with the model's answers written
into the fillable slots, each answer annotated with a domain-membership
check against the registry's taxonomy domains. Every run is persisted
separately, because the determinism experiment needs repeated independent
fills of the same form to compare.

Design rules:
- Evidence boundary: the model receives only the CVE's own record
  metadata already carried by the empty form (title, description, CWE ids,
  reference URLs, affected products). No BF chain, no catalogue field, no
  published-specification content is ever included, preserving the
  clean-evidence invariant.
- Fill scope: the model fills the FREE, FREE-AT-ROOT, and
  PARTIALLY-DERIVED axes. Weakness-level axes are ordered arrays, root
  first, sink last. DERIVED slots are never sent to the model; they remain
  rule-pending. C7 (vendor:product) is filled programmatically from the
  record, not by the model. W12 (sites) is optional free text.
- Determinism controls: temperature defaults to 0 (greedy) and the
  request carries a response_format JSON schema built from the registry's
  own value domains, so enumerable axes are constrained to legal taxa by
  decoding, not by hope.

No FastAPI imports here; the router lives in fill_api.py.
"""

import hashlib
import json
import os
import re
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import config
import evidence_context
import slot_generation as sg
from llm_client import call_llm, LLMError

GENERATOR_VERSION = "1.0.0"

# Index updates are read-modify-write; serialize them within the
# process and write atomically (temp file plus rename) so a crash or a
# concurrent request can never truncate or lose an index.
_INDEX_LOCK = threading.Lock()


def _atomic_write_text(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent),
                               prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

FILLABLE = ("FREE", "FREE-AT-ROOT", "PARTIALLY-DERIVED")

# chain-level slots handled specially
_PROGRAMMATIC = {"C7"}          # filled from the record, not by the model
_OPTIONAL_FREE_TEXT = {"W12"}   # sites; model may leave empty


class FillError(Exception):
    """Raised for fill-time failures (transport, parse, invalid input)."""


# ---------------------------------------------------------------------------
# Registry-driven schema and prompt
# ---------------------------------------------------------------------------

def _registry_domains(registry: Dict[str, Any]) -> Dict[str, Any]:
    by_id = {s["id"]: s for s in registry["slots"]}
    w1 = by_id["W1"]["value_domain_from_taxonomy"]
    w5 = by_id["W5"]["value_domain_from_taxonomy"]
    w6 = by_id["W6"]["value_domain_from_taxonomy"]["by_type_union"]
    w8 = by_id["W8"]["value_domain_from_taxonomy"]
    w9 = by_id["W9"]["value_domain_from_taxonomy"]["by_type_union"]
    c3 = by_id["C3"]["value_domain_from_taxonomy"]
    op_attr = by_id["W10"]["value_domain_from_taxonomy"]
    od_attr = by_id["W11"]["value_domain_from_taxonomy"]
    return {
        "operations": w1["all_operations"],
        "operations_by_class": w1["operations_by_class"],
        "cause_types": w5,
        "cause_values": w6,
        "consequence_types": w8,
        "consequence_values": w9,
        "root_cause_categories": c3,
        "operation_attribute_types": sorted(op_attr),
        "operand_attribute_types": sorted(od_attr),
        "op_attr_domains": op_attr,
        "od_attr_domains": od_attr,
    }


def build_fill_schema(registry: Dict[str, Any]) -> dict:
    """A strict JSON schema for the model's answer object, with the
    enumerable axes constrained to the registry's own taxonomy domains."""
    d = _registry_domains(registry)
    weak_arr = lambda enum: {  # noqa: E731 - local shorthand
        "type": "array", "minItems": 1, "maxItems": 8,
        "items": {"type": "string", "enum": enum},
    }
    attr_arr = lambda types: {  # noqa: E731
        "type": "array", "maxItems": 24,
        "items": {
            "type": "object",
            "properties": {
                "weakness_index": {"type": "integer", "minimum": 1,
                                   "maximum": 8},
                "attribute_type": {"type": "string", "enum": types},
                "value": {"type": "string", "maxLength": 60},
            },
            "required": ["weakness_index", "attribute_type", "value"],
            "additionalProperties": False,
        },
    }
    props = {
        "C1": {"type": "integer", "minimum": 1, "maximum": 8},
        "C2": {"type": "string",
               "enum": ["single-chain", "converged-chains"]},
        "C3": {"type": "string", "enum": d["root_cause_categories"]},
        "C4": {"type": "array", "minItems": 1, "maxItems": 3,
               "items": {"type": "string", "maxLength": 40}},
        "W1": weak_arr(d["operations"]),
        "W5_root": {"type": "string", "enum": d["cause_types"]},
        "W6_root": {"type": "string", "enum": d["cause_values"]},
        "W8": weak_arr(d["consequence_types"]),
        "W9": weak_arr(d["consequence_values"]),
        "W10": attr_arr(d["operation_attribute_types"]),
        "W11": attr_arr(d["operand_attribute_types"]),
        "W12": {"type": "array", "maxItems": 8,
                "items": {"type": "string", "maxLength": 200}},
        "rationale": {"type": "string", "maxLength": 1200},
    }
    required = [k for k in props if k not in ("W12", "rationale")]
    return {"type": "object", "properties": props,
            "required": required, "additionalProperties": False}


_AXIS_GUIDE = """\
C1: number of weaknesses in the chain (root to sink).
C2: single-chain, or converged-chains when separate chains meet.
C3: the root cause category of the first weakness.
C4: the failure class acronym(s) the final error is exploited toward.
W1: the operation of each weakness, ordered root first, sink last.
W5_root: the cause type of the root weakness only.
W6_root: the cause value of the root weakness only.
W8: the consequence type of each weakness, same order as W1.
W9: the consequence value of each weakness, same order as W1;
    the last entry is the final error.
W10: operation attributes, each tagged with its weakness index (1 = root).
W11: operand attributes, each tagged with its weakness index.
W12: optional code sites (file, function, commit) named in the evidence.
rationale: at most three sentences on the key evidence relied on."""


def build_fill_prompt(doc: Dict[str, Any],
                      evidence_text: Optional[str] = None) -> str:
    md = doc["metadata"]
    refs = "\n".join(f"  - {u}" for u in md.get("references", [])[:12]) or "  (none)"
    ev_block = ""
    if evidence_text:
        ev_block = ("\nFETCHED EVIDENCE (advisory and fix code; the patch "
                    "shows the code with the bug and the code as fixed)\n"
                    + evidence_text)
    aff = "; ".join(f"{a.get('vendor')}:{a.get('product')}"
                    for a in md.get("affected", [])[:6]) or "(none)"
    return f"""You are performing NIST Bugs Framework (BF, SP 800-231) dimension \
classification for one CVE. Fill every axis listed below using ONLY the \
evidence given. Do not invent facts not supported by the evidence. If the \
evidence underdetermines an axis, choose the best-supported value.

EVIDENCE
CVE: {doc['cve']}
Title: {md.get('title') or '(none)'}
Description: {md.get('description') or '(none)'}
CWE ids in record: {', '.join(md.get('cwes', [])) or '(none)'}
Affected: {aff}
Reference URLs (context only):
{refs}
{ev_block}
AXES TO FILL
{_AXIS_GUIDE}

Answer with a single JSON object matching the required schema. JSON only, \
no other text."""


# ---------------------------------------------------------------------------
# Domain checks (post-fill, recorded, never silently corrected)
# ---------------------------------------------------------------------------

def domain_check(answers: Dict[str, Any],
                 registry: Dict[str, Any]) -> Dict[str, str]:
    d = _registry_domains(registry)
    checks: Dict[str, str] = {}

    def member(vals, domain):
        vals = vals if isinstance(vals, list) else [vals]
        bad = [v for v in vals if v not in domain]
        return "pass" if not bad else f"outside-domain: {sorted(set(bad))}"

    if "W1" in answers:
        checks["W1"] = member(answers["W1"], d["operations"])
    if "W5_root" in answers:
        checks["W5_root"] = member(answers["W5_root"], d["cause_types"])
    if "W6_root" in answers:
        checks["W6_root"] = member(answers["W6_root"], d["cause_values"])
    if "W8" in answers:
        checks["W8"] = member(answers["W8"], d["consequence_types"])
    if "W9" in answers:
        checks["W9"] = member(answers["W9"], d["consequence_values"])
    if "C3" in answers:
        checks["C3"] = member(answers["C3"], d["root_cause_categories"])
    # length consistency: weakness arrays should match C1
    n = answers.get("C1")
    if isinstance(n, int):
        for k in ("W1", "W8", "W9"):
            v = answers.get(k)
            if isinstance(v, list) and len(v) != n:
                checks[f"{k}_length"] = f"mismatch: C1={n}, len({k})={len(v)}"
    return checks


# ---------------------------------------------------------------------------
# The fill operation
# ---------------------------------------------------------------------------

def fill_document(cve_id: str,
                  empty_doc: Optional[Dict[str, Any]] = None,
                  transport: Callable = call_llm) -> Dict[str, Any]:
    """Fill one empty form. `transport` is injectable for tests."""
    cve_id = sg.normalize_cve_id(cve_id)
    if empty_doc is None:
        try:
            empty_doc = sg.load_doc(cve_id)
        except sg.SlotGenError:
            # form absent (deleted or never generated): regenerate it from
            # the pinned record and persist it, so the run proceeds and the
            # store heals itself
            empty_doc = sg.generate_and_save(cve_id)
    registry = sg.load_registry()
    schema = build_fill_schema(registry)
    evidence_text, evidence_prov = evidence_context.gather(
        cve_id, empty_doc.get("metadata"),
        bool(getattr(config, "FILL_USE_EVIDENCE", True)))
    prompt = build_fill_prompt(empty_doc, evidence_text=evidence_text)

    debug: Dict[str, Any] = {}
    t0 = time.time()
    try:
        answers = transport(
            prompt,
            base_url=config.LLM_BASE_URL,
            model=config.LLM_MODEL,
            timeout=float(config.LLM_TIMEOUT),
            max_tokens=int(getattr(config, "FILL_MAX_TOKENS", 2048)),
            json_schema=schema if config.LLM_CONSTRAINED else None,
            schema_name="bf_slot_fill",
            temperature=float(getattr(config, "FILL_TEMPERATURE", 0.0)),
            repetition_penalty=float(getattr(config, "LLM_REPETITION_PENALTY", 1.0)),
            frequency_penalty=float(getattr(config, "LLM_FREQUENCY_PENALTY", 0.0)),
            presence_penalty=float(getattr(config, "LLM_PRESENCE_PENALTY", 0.0)),
            api_mode=config.LLM_API_MODE,
            debug=debug,
        )
    except LLMError as exc:
        raise FillError(f"model call failed for {cve_id}: {exc}") from exc
    latency = round(time.time() - t0, 3)
    if not isinstance(answers, dict):
        raise FillError(f"model returned non-object for {cve_id}")

    checks = domain_check(answers, registry)
    filled = json.loads(json.dumps(empty_doc))  # deep copy

    # write answers into the slot instances
    per_slot = {
        "C1": answers.get("C1"), "C2": answers.get("C2"),
        "C3": answers.get("C3"), "C4": answers.get("C4"),
        "W1": answers.get("W1"),
        "W5": {"root": answers.get("W5_root")},
        "W6": {"root": answers.get("W6_root")},
        "W8": answers.get("W8"), "W9": answers.get("W9"),
        "W10": answers.get("W10"), "W11": answers.get("W11"),
        "W12": answers.get("W12"),
    }
    for slot in filled["slots"]:
        sid = slot["id"]
        if sid in _PROGRAMMATIC:
            slot["value"] = filled["metadata"].get("affected") or []
            slot["value_status"] = "filled-programmatically-from-record"
        elif slot["classification"] in FILLABLE and sid in per_slot \
                and per_slot[sid] is not None:
            slot["value"] = per_slot[sid]
            slot["value_status"] = "filled-by-model"
            if sid in checks:
                slot["domain_check"] = checks[sid]
        # DERIVED and unanswered slots keep their sTODO_ placeholders

    raw_text = debug.get("raw_text") or json.dumps(answers, sort_keys=True)
    run_core = {
        "cve": cve_id,
        "empty_form_content_sha256": empty_doc.get("content_sha256"),
        "answers": answers,
        "domain_checks": checks,
        "nonce": time.time_ns(),
    }
    run_id = (f"{cve_id}_"
              f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_"
              f"{hashlib.sha256(json.dumps(run_core, sort_keys=True).encode()).hexdigest()[:8]}")
    filled["fill"] = {
        "run_id": run_id,
        "filler_version": GENERATOR_VERSION,
        "model": config.LLM_MODEL,
        "api_mode": config.LLM_API_MODE,
        "temperature": float(getattr(config, "FILL_TEMPERATURE", 0.0)),
        "constrained": bool(config.LLM_CONSTRAINED),
        "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
        "response_sha256": hashlib.sha256(str(raw_text).encode()).hexdigest(),
        "latency_seconds": latency,
        "finish_reason": debug.get("finish_reason"),
        "domain_checks": checks,
        "evidence": evidence_prov,
        "rationale": answers.get("rationale", ""),
        "filled_at": datetime.now(timezone.utc).isoformat(),
    }
    filled["document_type"] = "cve_candidate_slots_filled"
    return filled


# ---------------------------------------------------------------------------
# Persistence: one file per run, plus an index
# ---------------------------------------------------------------------------

def fills_dir() -> Path:
    d = Path(getattr(config, "FILL_OUTPUT_DIR", "slots_filled"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def run_path(run_id: str) -> Path:
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}_[0-9TZ]+_[0-9a-f]{8}", run_id):
        raise FillError(f"invalid run id: {run_id!r}")
    return fills_dir() / f"filled_{run_id}.json"


def _index_path() -> Path:
    return fills_dir() / "_fills_index.json"


def load_index() -> Dict[str, Any]:
    p = _index_path()
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            pass
    return {"runs": {}}


def save_fill(filled: Dict[str, Any]) -> Path:
    run_id = filled["fill"]["run_id"]
    p = run_path(run_id)
    _atomic_write_text(p, json.dumps(filled, indent=2, sort_keys=True,
                                     ensure_ascii=False))
    with _INDEX_LOCK:
        idx = load_index()
        idx["runs"][run_id] = {
            "cve": filled["cve"],
            "file": p.name,
            "filled_at": filled["fill"]["filled_at"],
            "model": filled["fill"]["model"],
            "temperature": filled["fill"]["temperature"],
            "domain_check_failures": sorted(
                k for k, v in filled["fill"]["domain_checks"].items()
                if v != "pass"),
            "stratum": filled["stratum"]["stratum"],
        }
        _atomic_write_text(_index_path(),
                           json.dumps(idx, indent=2, sort_keys=True))
    return p


def load_run(run_id: str) -> Dict[str, Any]:
    p = run_path(run_id)
    if not p.exists():
        raise FillError(f"no fill run {run_id}")
    return json.loads(p.read_text(encoding="utf-8"))


def runs_for(cve_id: str) -> List[Dict[str, Any]]:
    cve_id = sg.normalize_cve_id(cve_id)
    idx = load_index()["runs"]
    return [dict(run_id=k, **v) for k, v in sorted(idx.items())
            if v["cve"] == cve_id]


def count_fills(cve_id: str) -> int:
    """How many successful fill runs are already stored for this CVE."""
    return len(runs_for(cve_id))


def fill_and_save(cve_id: str, transport: Callable = call_llm) -> Dict[str, Any]:
    filled = fill_document(cve_id, transport=transport)
    save_fill(filled)
    return filled
