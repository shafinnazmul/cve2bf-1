#!/usr/bin/env python3
"""Chain generation from per-CVE candidate-slots documents (pure logic).

Implements the determinism-evidence experiment: a candidate-slots document
with identical populated data should yield the identical BF chain under
SP 800-231. Each generation run sends the document's evidence context to the
configured vLLM model (greedy decoding by default, constrained to the closed
SP 800-231 vocabulary via the existing llm_client schema) and appends the
resulting chain to the CVE's cumulative chains file, grouped by slot-matrix.

Cumulative file layout (chains_out/cve-xxxx-yyyy-chains.json), a superset of
the task's example (run metadata is added inside each chain entry so
every chain is auditable; the example's fields are kept exactly):

    [
      {
        "cve": "CVE-XXXX-YYYY",
        "matrix_key": "<sha256 of the canonical slot-matrix>",
        "slot-matrix": {"C1": "...", ..., "W9": "..."},
        "chains": [
          {"chain": {...}, "run": {...}},
          ...
        ]
      },
      ...
    ]

Recorded decisions:
- The slot-matrix is the mapping {slot id -> value} taken from the
  document's slots array; the grouping key is the SHA-256 of the canonical
  (sorted-keys) JSON of {cve, slot-matrix}. Two documents for one CVE with
  identical slot values group together; any differing slot value forms a new
  group. Each chain entry additionally records the prompt SHA-256, so input
  variation inside a group (for example a refetched description) is
  detectable rather than silent.
- Mock mode exists so the pipeline can be validated without the
  model; a mock chain is deterministic, clearly marked "mock": true, and
  must never be pooled with real runs in analysis (the identicality module
  separates them).
- Decoding defaults to temperature 0 (greedy) with the constrained
  json_schema, and every run records model, transport, temperature, and
  prompt hash, so the determinism claim is about a fully pinned generation
  configuration.
"""

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import config
import evidence_context
import llm_client as L
from verify_chain import verify_chain

HERE = Path(__file__).resolve().parent
GENERATOR_VERSION = "1.0.0"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


class ChainGenError(Exception):
    """Invalid slot document, transport failure, or unusable model output."""


# ---------------------------------------------------------------------------
# Slot documents, slot-matrix, grouping key
# ---------------------------------------------------------------------------

def load_slot_doc(path) -> Dict[str, Any]:
    p = Path(path)
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ChainGenError(f"cannot read slot document {p}: {exc}") from exc
    if doc.get("document_type") not in (
            "cve_candidate_slots_instantiation",
            "cve_candidate_slots_filled"):
        raise ChainGenError(f"{p} is not a candidate-slots document")
    cve = str(doc.get("cve", ""))
    if not CVE_RE.fullmatch(cve):
        raise ChainGenError(f"{p} carries an invalid CVE id: {cve!r}")
    return doc


def slot_matrix(doc: Dict[str, Any]) -> Dict[str, str]:
    """The {slot id -> value} mapping, in slot id order."""
    return {s["id"]: s.get("value", "") for s in doc.get("slots", [])}


def matrix_key(cve: str, matrix: Dict[str, str]) -> str:
    payload = json.dumps({"cve": cve, "slot-matrix": matrix},
                         sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Prompt (deterministic: a pure function of the document)
# ---------------------------------------------------------------------------

def build_prompt_from_slots(doc: Dict[str, Any],
                            evidence_text: Optional[str] = None) -> str:
    md = doc.get("metadata", {}) or {}
    matrix = slot_matrix(doc)
    populated = {k: v for k, v in matrix.items()
                 if v and not str(v).startswith("sTODO_")}
    refs = md.get("references", []) or []
    lines = [
        "You are a vulnerability analyst producing a NIST Bugs Framework "
        "(BF, SP 800-231) weakness chain for one CVE.",
        "",
        f"CVE: {doc.get('cve')}",
        f"Title: {md.get('title') or '(none)'}",
        f"Description: {md.get('description') or '(none)'}",
        f"CWE(s) in record: {', '.join(md.get('cwes', []) or []) or 'none'}",
        "References: " + ("; ".join(refs[:10]) if refs else "none"),
    ]
    if evidence_text:
        lines += ["", "FETCHED EVIDENCE (advisory and fix code; the patch "
                      "shows the code with the bug and the code as fixed):",
                  evidence_text]
    if populated:
        lines += ["", "Pre-populated dimension values (honor them exactly):"]
        lines += [f"  {k} = {populated[k]}" for k in sorted(populated)]
    lines += [
        "",
        L._vocab_block(),
        "",
        "Produce the BF weakness chain as JSON with a `weaknesses` array "
        "(each element: step, class, cause, operation, consequence, "
        "is_final) and a `failures` array of failure classes. Use only the "
        "legal SP 800-231 taxa listed above. The final weakness has "
        "is_final true and its consequence is a final error.",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Generation
# ---------------------------------------------------------------------------

def _mock_chain(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic stand-in used only for pipeline validation."""
    cve = doc.get("cve")
    seed = int(hashlib.sha256(
        matrix_key(cve, slot_matrix(doc)).encode()).hexdigest()[:8], 16)
    # A small set of verifier-legal weakness patterns; the seed picks one, so
    # different slot-matrices tend to get different (but always legal) chains
    # while one matrix always gets the same chain.
    templates = [
        {"class": "MUS", "cause": "Wrong Size", "operation": "Write",
         "consequence": "Buffer Overflow"},
        {"class": "MUS", "cause": "Wrong Size", "operation": "Read",
         "consequence": "Buffer Over-Read"},
        {"class": "MAD", "cause": "Wrong Size Used", "operation": "Allocate",
         "consequence": "Not Enough Memory Allocated"},
    ]
    legal = [w for w in templates
             if w["class"] in L.V.WEAKNESS_CLASSES
             and w["operation"] in L.V.ALL_OPERATIONS
             and w["cause"] in L.V.ALL_CAUSE_VALUES
             and w["consequence"] in L.V.ALL_CONSEQUENCE_VALUES] or templates[:1]
    w = dict(legal[seed % len(legal)], step=1, is_final=True)
    fails = sorted(L.V.FAILURE_CLASSES)
    return {
        "cve": cve,
        "weaknesses": [w],
        "failures": [{"class": fails[seed % len(fails)]}],
    }


def generate_chain(doc: Dict[str, Any], *, mock: bool = False,
                   verify: bool = True,
                   temperature: Optional[float] = None) -> Dict[str, Any]:
    """One generation run: returns the chain entry {chain, run}."""
    evidence_text, evidence_prov = (None, {"evidence_used": False,
                                            "reason": "mock mode"})
    if not mock:
        evidence_text, evidence_prov = evidence_context.gather(
            doc.get("cve"), doc.get("metadata"),
            bool(getattr(config, "CHAIN_USE_EVIDENCE", True)))
    prompt = build_prompt_from_slots(doc, evidence_text=evidence_text)
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    temp = (float(getattr(config, "CHAIN_GEN_TEMPERATURE", 0.0))
            if temperature is None else float(temperature))
    run: Dict[str, Any] = {
        "generator_version": GENERATOR_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mock": bool(mock),
        "model": None if mock else config.LLM_MODEL,
        "api_mode": None if mock else config.LLM_API_MODE,
        "temperature": temp,
        "constrained": bool(getattr(config, "LLM_CONSTRAINED", True)),
        "prompt_sha256": prompt_sha,
        "evidence": evidence_prov,
        "slot_doc_content_sha256": doc.get("content_sha256"),
    }
    if mock:
        raw = _mock_chain(doc)
    else:
        schema = (L.build_chain_schema()
                  if getattr(config, "LLM_CONSTRAINED", True) else None)
        try:
            raw = L.call_llm(
                prompt,
                base_url=config.LLM_BASE_URL,
                model=config.LLM_MODEL,
                timeout=float(config.LLM_TIMEOUT),
                max_tokens=int(config.LLM_MAX_TOKENS),
                stop=list(getattr(L, "DEFAULT_STOP", []) or []) or None,
                json_schema=schema,
                temperature=temp,
                repetition_penalty=float(getattr(config, "LLM_REPETITION_PENALTY", 1.0)),
                frequency_penalty=float(getattr(config, "LLM_FREQUENCY_PENALTY", 0.0)),
                presence_penalty=float(getattr(config, "LLM_PRESENCE_PENALTY", 0.0)),
                api_mode=config.LLM_API_MODE,
            )
        except L.LLMError as exc:
            raise ChainGenError(f"model call failed: {exc}") from exc
    chain = L.coerce_to_chain(raw, doc.get("cve"),
                              model=None if mock else config.LLM_MODEL)
    if verify:
        try:
            vr = verify_chain(chain, strict=False)
            def _s(v):
                return getattr(v, "message", None) or str(v)
            run["verifier"] = {
                "ok": bool(getattr(vr, "ok", False)),
                "errors": [_s(e) for e in (getattr(vr, "errors", []) or [])],
                "warnings": [_s(w) for w in
                             (getattr(vr, "warnings", []) or [])],
            }
        except Exception as exc:  # noqa: BLE001 - verification is advisory here
            run["verifier"] = {"ok": False,
                               "errors": [f"verifier raised: {exc}"],
                               "warnings": []}
    chain_payload = json.dumps(chain, sort_keys=True, ensure_ascii=False)
    run["chain_sha256"] = hashlib.sha256(
        chain_payload.encode("utf-8")).hexdigest()
    return {"chain": chain, "run": run}


# ---------------------------------------------------------------------------
# Cumulative per-CVE chains file
# ---------------------------------------------------------------------------

def chains_dir() -> Path:
    d = Path(getattr(config, "CHAINS_OUTPUT_DIR", str(HERE / "chains_out")))
    d.mkdir(parents=True, exist_ok=True)
    return d


def chains_path(cve: str) -> Path:
    return chains_dir() / f"{cve.lower()}-chains.json"


def load_chains_file(cve: str) -> List[Dict[str, Any]]:
    p = chains_path(cve)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception as exc:  # noqa: BLE001
        raise ChainGenError(f"corrupt chains file {p}: {exc}") from exc


def _atomic_write(path: Path, data) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def append_chain(doc: Dict[str, Any],
                 entry: Dict[str, Any]) -> Tuple[Path, str, int]:
    """Append one chain entry to the CVE's cumulative file, grouping by
    slot-matrix. Returns (path, matrix_key, group_chain_count)."""
    cve = doc.get("cve")
    matrix = slot_matrix(doc)
    key = matrix_key(cve, matrix)
    data = load_chains_file(cve)
    group = next((g for g in data if g.get("matrix_key") == key), None)
    if group is None:
        group = {"cve": cve, "matrix_key": key,
                 "slot-matrix": matrix, "chains": []}
        data.append(group)
    group["chains"].append(entry)
    _atomic_write(chains_path(cve), data)
    return chains_path(cve), key, len(group["chains"])


def count_chains_for_doc(doc: Dict[str, Any],
                        include_mock: bool = False) -> int:
    """How many chains are already stored for this document's slot-matrix
    group (real chains only unless include_mock)."""
    cve = doc.get("cve")
    key = matrix_key(cve, slot_matrix(doc))
    for g in load_chains_file(cve):
        if g.get("matrix_key") == key:
            return sum(1 for e in g.get("chains", [])
                       if include_mock or not e.get("run", {}).get("mock"))
    return 0


def generate_and_append(slot_doc_path, *, mock: bool = False,
                        verify: bool = True,
                        temperature: Optional[float] = None) -> Dict[str, Any]:
    doc = load_slot_doc(slot_doc_path)
    entry = generate_chain(doc, mock=mock, verify=verify,
                           temperature=temperature)
    path, key, count = append_chain(doc, entry)
    return {"cve": doc.get("cve"), "file": str(path), "matrix_key": key,
            "chains_in_group": count,
            "chain_sha256": entry["run"]["chain_sha256"],
            "mock": entry["run"]["mock"],
            "verifier_ok": entry["run"].get("verifier", {}).get("ok")}
