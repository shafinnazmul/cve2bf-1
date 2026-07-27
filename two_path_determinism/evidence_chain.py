#!/usr/bin/env python3
"""Generate a BF chain for a CVE directly from evidence, repeatably and stored.

This is the second chain path: the model is asked for a BF weakness chain from
the CVE's own evidence (its record plus, when enabled, the fetched advisory
and fix code), without a filled candidate-slots form in between. It exists so
the study can compare the dimension-mediated chain (from a filled form) with
the direct chain (from evidence) and measure how far the 22-dimension
abstraction preserves the mapping.

The chain uses the identical schema, coercion, verifier, and canonicalization
as the slots-based path (`chain_generation`), so the two paths' outputs are
directly comparable. Every run is stored in the same cumulative per-CVE format
(a list of groups, each with chain entries), written to
EVIDENCE_CHAINS_OUTPUT_DIR, so the chain-determinism metrics and the pinning
methodology apply to this path unchanged. All rounds for one CVE share one
group keyed by the CVE and the evidence fingerprint, since the input is the
same evidence every round.
"""

import hashlib
import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import config
import evidence_context
import llm_client as L
import slot_generation as sg
from verify_chain import verify_chain

GENERATOR_VERSION = "1.0.0"
HERE = Path(__file__).resolve().parent
_INDEX_LOCK = threading.Lock()


class EvidenceChainError(Exception):
    pass


def output_dir() -> Path:
    d = Path(getattr(config, "EVIDENCE_CHAINS_OUTPUT_DIR",
                     str(HERE / "evidence_chains_out")))
    d.mkdir(parents=True, exist_ok=True)
    return d


def chains_path(cve: str) -> Path:
    return output_dir() / f"{cve.lower()}-evidence-chains.json"


def _atomic_write(path: Path, data) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def build_evidence_prompt(cve: str, md: Dict[str, Any],
                          evidence_text: Optional[str]) -> str:
    refs = md.get("references", []) or []
    lines = [
        "You are performing NIST Bugs Framework (BF, SP 800-231) chain "
        "construction for one CVE, directly from its evidence.",
        "Produce the BF weakness chain: an ordered list of weaknesses, each "
        "with its class, cause, operation, and consequence, the sink marked "
        "final, and the failure class(es) the final error is exploited "
        "toward. Use ONLY the evidence given; do not invent facts.",
        "",
        f"CVE: {cve}",
        f"Title: {md.get('title') or '(none)'}",
        f"Description: {md.get('description') or '(none)'}",
        f"CWE ids in record: {', '.join(md.get('cwes', [])) or '(none)'}",
        "References: " + ("; ".join(refs[:10]) if refs else "none"),
    ]
    if evidence_text:
        lines += ["", "FETCHED EVIDENCE (advisory and fix code; the patch "
                      "shows the code with the bug and the code as fixed):",
                  evidence_text]
    lines += ["", "Answer with a single JSON object for the chain. JSON only."]
    return "\n".join(lines)


def generate_evidence_chain(cve: str,
                            metadata: Optional[Dict[str, Any]] = None,
                            *, mock: bool = False, verify: bool = True,
                            temperature: Optional[float] = None
                            ) -> Dict[str, Any]:
    cve = sg.normalize_cve_id(cve)
    if metadata is None:
        try:
            doc = sg.load_doc(cve)
        except sg.SlotGenError:
            # form absent (deleted or never generated): regenerate it from
            # the pinned record and persist it, so the run proceeds and the
            # store heals itself
            doc = sg.generate_and_save(cve)
        metadata = doc.get("metadata", {})
    evidence_text, evidence_prov = (None, {"evidence_used": False,
                                           "reason": "mock mode"})
    if not mock:
        evidence_text, evidence_prov = evidence_context.gather(
            cve, metadata, bool(getattr(config, "CHAIN_USE_EVIDENCE", True)))
    prompt = build_evidence_prompt(cve, metadata, evidence_text)
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    temp = (float(getattr(config, "CHAIN_GEN_TEMPERATURE", 0.0))
            if temperature is None else float(temperature))
    run: Dict[str, Any] = {
        "generator_version": GENERATOR_VERSION, "path": "evidence",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mock": bool(mock), "model": None if mock else config.LLM_MODEL,
        "api_mode": None if mock else config.LLM_API_MODE, "temperature": temp,
        "constrained": bool(getattr(config, "LLM_CONSTRAINED", True)),
        "prompt_sha256": prompt_sha, "evidence": evidence_prov,
    }
    if mock:
        raw = {"weaknesses": [{"step": 1, "class": "DVL",
                               "cause": "Missing Code", "operation": "Validate",
                               "consequence": "Invalid Data",
                               "is_final": True}],
               "failures": [{"class": "sTODO_FLR"}]}
    else:
        schema = (L.build_chain_schema()
                  if getattr(config, "LLM_CONSTRAINED", True) else None)
        try:
            raw = L.call_llm(prompt, base_url=config.LLM_BASE_URL,
                             model=config.LLM_MODEL,
                             timeout=float(config.LLM_TIMEOUT),
                             max_tokens=int(config.LLM_MAX_TOKENS),
                             stop=list(getattr(L, "DEFAULT_STOP", []) or [])
                             or None, json_schema=schema, temperature=temp,
                repetition_penalty=float(getattr(config, "LLM_REPETITION_PENALTY", 1.0)),
                frequency_penalty=float(getattr(config, "LLM_FREQUENCY_PENALTY", 0.0)),
                presence_penalty=float(getattr(config, "LLM_PRESENCE_PENALTY", 0.0)),
                             api_mode=config.LLM_API_MODE)
        except L.LLMError as exc:
            raise EvidenceChainError(f"model call failed: {exc}") from exc
    chain = L.coerce_to_chain(raw, cve,
                              model=None if mock else config.LLM_MODEL)
    if verify:
        try:
            vr = verify_chain(chain, strict=False)
            _s = lambda v: getattr(v, "message", None) or str(v)  # noqa: E731
            run["verifier"] = {
                "ok": bool(getattr(vr, "ok", False)),
                "errors": [_s(e) for e in (getattr(vr, "errors", []) or [])],
                "warnings": [_s(w) for w in
                             (getattr(vr, "warnings", []) or [])]}
        except Exception as exc:  # noqa: BLE001
            run["verifier"] = {"ok": False,
                               "errors": [f"verifier raised: {exc}"],
                               "warnings": []}
    run["chain_sha256"] = hashlib.sha256(
        json.dumps(chain, sort_keys=True, ensure_ascii=False)
        .encode("utf-8")).hexdigest()
    return {"chain": chain, "run": run}


def append_evidence_chain(cve: str, entry: Dict[str, Any]
                          ) -> Tuple[Path, int]:
    """Append one evidence-chain entry to the CVE's cumulative file. All
    rounds share one group keyed by the CVE and the evidence fingerprint,
    since the input is the same evidence."""
    cve = sg.normalize_cve_id(cve)
    ev_sha = entry["run"].get("evidence", {}).get("evidence_sha256", "none")
    key = hashlib.sha256(f"{cve}:evidence:{ev_sha}".encode()).hexdigest()
    with _INDEX_LOCK:
        p = chains_path(cve)
        data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else []
        group = next((g for g in data if g.get("matrix_key") == key), None)
        if group is None:
            group = {"cve": cve, "matrix_key": key, "path": "evidence",
                     "slot-matrix": {}, "chains": []}
            data.append(group)
        group["chains"].append(entry)
        _atomic_write(p, data)
        return p, len(group["chains"])


def count_chains(cve: str, include_mock: bool = False) -> int:
    """How many evidence chains are already stored for this CVE (real chains
    only unless include_mock)."""
    cve = sg.normalize_cve_id(cve)
    p = chains_path(cve)
    if not p.exists():
        return 0
    data = json.loads(p.read_text(encoding="utf-8"))
    return sum(1 for g in data for e in g.get("chains", [])
               if include_mock or not e.get("run", {}).get("mock"))


def generate_and_append(cve: str, *, mock: bool = False, verify: bool = True,
                        temperature: Optional[float] = None) -> Dict[str, Any]:
    entry = generate_evidence_chain(cve, mock=mock, verify=verify,
                                    temperature=temperature)
    p, n = append_evidence_chain(cve, entry)
    return {"cve": sg.normalize_cve_id(cve), "file": str(p),
            "chains_in_group": n, "mock": bool(mock),
            "chain_sha256": entry["run"]["chain_sha256"]}
