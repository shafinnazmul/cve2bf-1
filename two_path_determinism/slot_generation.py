#!/usr/bin/env python3
"""Per-CVE candidate-slots instantiation (pure logic, FastAPI-free).

Given a CVE identifier, this module fetches the pinned CVE JSON 5.0 record,
extracts the metadata the selection methodology defines, assigns the BF-family
stratum through the frozen crosswalk, and instantiates the pinned dimension
registry (data/candidate_slots.json) into a per-CVE document: every registry
slot, carried with its classification and value domain, plus a per-CVE value
field that is an explicit sTODO_ placeholder for FREE slots (the mapping
experiment fills those; this module never guesses a BF value) and a rule note
for DERIVED slots.

Design rules:
- The per-CVE deliverable is the registry instantiated with the CVE's
  evidence context and placeholders, never with fabricated BF values.
- Record retrieval order is (1) a local corpus directory when
  SLOTS_CORPUS_DIR is set (offline, reproducible), (2) the raw GitHub mirror
  of CVEProject/cvelistV5 at the path cves/<year>/<bucket>/<CVE>.json where
  bucket is (number // 1000) followed by "xxx".

Determinism: for a fixed record, registry, and crosswalk, the emitted document
is byte-stable (sorted keys) and carries a content SHA-256 over its
determinism-relevant payload (everything except the generation timestamp).
"""

import csv
import hashlib
import json
import os
import tempfile
import threading
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import config

HERE = Path(__file__).resolve().parent
DATA_DIR = HERE / "data"

GENERATOR_VERSION = "1.0.0"

# Serialize index read-modify-write within the process and write both
# documents and the index atomically (temp file plus rename).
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
RAW_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"

CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9'\-]*")

_FAMILY_TO_STRATUM = {"_INP": "S1", "_MEM": "S2", "_DAT": "S3"}


class SlotGenError(Exception):
    """Raised for invalid identifiers, missing records, or fetch failures."""


# ---------------------------------------------------------------------------
# Pinned inputs (loaded once; cheap, small files)
# ---------------------------------------------------------------------------

def load_registry() -> Dict[str, Any]:
    with open(DATA_DIR / "candidate_slots.json", encoding="utf-8") as fh:
        return json.load(fh)


def registry_sha256() -> str:
    return hashlib.sha256((DATA_DIR / "candidate_slots.json").read_bytes()).hexdigest()


def load_crosswalk() -> Dict[int, str]:
    xw: Dict[int, str] = {}
    with open(DATA_DIR / "cwe_to_bf_family_crosswalk.csv", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["bf_family"] != "NONE":
                xw[int(row["cwe_id"])] = row["bf_family"]
    return xw


def load_draw_list() -> List[Dict[str, str]]:
    with open(DATA_DIR / "draw_list.csv", newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


# ---------------------------------------------------------------------------
# Record retrieval
# ---------------------------------------------------------------------------

def normalize_cve_id(cve_id: str) -> str:
    cve_id = (cve_id or "").strip().upper()
    if not CVE_RE.fullmatch(cve_id):
        raise SlotGenError(f"not a valid CVE identifier: {cve_id!r}")
    return cve_id


def corpus_relpath(cve_id: str) -> str:
    """cves/<year>/<bucket>/<CVE>.json with bucket = number//1000 + 'xxx'."""
    m = CVE_RE.fullmatch(cve_id)
    year, num = m.group(1), int(m.group(2))
    return f"{year}/{num // 1000}xxx/{cve_id}.json"


def fetch_record(cve_id: str) -> Dict[str, Any]:
    """Local pinned corpus first (SLOTS_CORPUS_DIR), then the raw mirror."""
    rel = corpus_relpath(cve_id)
    corpus_dir = getattr(config, "SLOTS_CORPUS_DIR", "") or ""
    if corpus_dir:
        # expand a leading ~ so a home-relative corpus path (the default
        # ~/.cve2bf/cves, or any value set in config.toml) resolves correctly
        p = Path(corpus_dir).expanduser() / rel
        if p.exists():
            raw = p.read_bytes()
            return _record_from_bytes(raw, source=f"local:{p}")
    url = f"{RAW_BASE}/{rel}"
    timeout = float(getattr(config, "SLOTS_FETCH_TIMEOUT", 20.0))
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            raw = resp.read()
    except Exception as exc:  # noqa: BLE001 - surfaced as domain error
        raise SlotGenError(f"record fetch failed for {cve_id}: {exc}") from exc
    return _record_from_bytes(raw, source=url)


def _record_from_bytes(raw: bytes, source: str) -> Dict[str, Any]:
    try:
        rec = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise SlotGenError(f"record at {source} is not valid JSON: {exc}") from exc
    rec["_retrieval"] = {"source": source,
                         "record_sha256": hashlib.sha256(raw).hexdigest()}
    return rec


# ---------------------------------------------------------------------------
# Metadata extraction (mirrors the frame builder of the selection run)
# ---------------------------------------------------------------------------

def _extract_cwes(container: Optional[Dict[str, Any]]) -> List[int]:
    out: List[int] = []
    for pt in (container or {}).get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            m = re.fullmatch(r"CWE-(\d+)", str(d.get("cweId") or "").strip())
            if m:
                out.append(int(m.group(1)))
    return out


def extract_metadata(record: Dict[str, Any]) -> Dict[str, Any]:
    meta = record.get("cveMetadata", {}) or {}
    cna = (record.get("containers", {}) or {}).get("cna", {}) or {}

    description, desc_words = "", 0
    for d in cna.get("descriptions", []) or []:
        if str(d.get("lang", "")).lower().startswith("en"):
            val = d.get("value") or ""
            n = len(WORD_RE.findall(val))
            if n > desc_words:
                description, desc_words = val, n

    cwes, cwe_source = _extract_cwes(cna), "cna"
    if not cwes:
        for adp in (record.get("containers", {}) or {}).get("adp", []) or []:
            cwes = _extract_cwes(adp)
            if cwes:
                cwe_source = "adp"
                break
    if not cwes:
        cwe_source = ""

    references = [r.get("url") for r in cna.get("references", []) or [] if r.get("url")]
    affected = [{"vendor": a.get("vendor"), "product": a.get("product")}
                for a in cna.get("affected", []) or []][:10]

    return {
        "cve_id": meta.get("cveId"),
        "state": (meta.get("state") or "").upper(),
        "date_published": meta.get("datePublished"),
        "date_updated": meta.get("dateUpdated"),
        "assigner": meta.get("assignerShortName"),
        "title": cna.get("title") or "",
        "description": description,
        "description_word_count": desc_words,
        "cwes": [f"CWE-{c}" for c in cwes],
        "cwe_source": cwe_source,
        "primary_cwe": f"CWE-{cwes[0]}" if cwes else "",
        "references": references,
        "affected": affected,
        "retrieval": record.get("_retrieval", {}),
    }


def assign_stratum(primary_cwe: str, crosswalk: Dict[int, str]) -> Dict[str, str]:
    """The five-stratum scheme of the selection run (S4a/S4b refinement)."""
    if not primary_cwe:
        return {"stratum": "S4b", "stratum_reason": "no-usable-cwe"}
    num = int(primary_cwe.split("-")[1])
    family = crosswalk.get(num)
    if family is None:
        return {"stratum": "S4a", "stratum_reason": "cwe-not-in-current-bf-scope"}
    return {"stratum": _FAMILY_TO_STRATUM[family], "stratum_reason": family}


# ---------------------------------------------------------------------------
# Per-CVE slot instantiation
# ---------------------------------------------------------------------------

def build_cve_slots(cve_id: str,
                    record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cve_id = normalize_cve_id(cve_id)
    registry = load_registry()
    crosswalk = load_crosswalk()
    if record is None:
        record = fetch_record(cve_id)
    md = extract_metadata(record)
    if md["cve_id"] and md["cve_id"].upper() != cve_id:
        raise SlotGenError(f"record identity mismatch: asked {cve_id}, "
                           f"record says {md['cve_id']}")
    strat = assign_stratum(md["primary_cwe"], crosswalk)

    slots = []
    for slot in registry["slots"]:
        inst = {
            "id": slot["id"],
            "level": slot["level"],
            "name": slot["name"],
            "classification": slot["classification"],
            "determining_rule": slot.get("determining_rule"),
            "value_domain_from_taxonomy": slot.get("value_domain_from_taxonomy"),
            "notes": slot.get("notes", ""),
        }
        if slot["classification"] in ("FREE", "FREE-AT-ROOT", "PARTIALLY-DERIVED"):
            inst["value"] = "sTODO_UNMAPPED"
            inst["value_status"] = ("to-be-determined-by-mapping"
                                    if slot["classification"] == "FREE"
                                    else "to-be-determined-at-root-or-by-rule")
        elif slot["classification"] == "DERIVED":
            inst["value"] = "sTODO_DERIVED-PENDING-FREE-SLOTS"
            inst["value_status"] = "computed-by-rule-once-free-slots-are-filled"
        else:  # FREE-TEXT
            inst["value"] = "sTODO_UNMAPPED"
            inst["value_status"] = "free-text-locational"
        slots.append(inst)

    doc = {
        "document_type": "cve_candidate_slots_instantiation",
        "generator_version": GENERATOR_VERSION,
        "cve": cve_id,
        "metadata": md,
        "stratum": strat,
        "provenance": {
            "registry_sha256": registry_sha256(),
            "registry_name": registry.get("registry_name"),
            "record_sha256": md["retrieval"].get("record_sha256"),
            "record_source": md["retrieval"].get("source"),
            "crosswalk_file": "data/cwe_to_bf_family_crosswalk.csv",
        },
        "slots": slots,
    }
    payload = json.dumps(doc, sort_keys=True, ensure_ascii=False)
    doc["content_sha256"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    doc["generated_at"] = datetime.now(timezone.utc).isoformat()
    return doc


# ---------------------------------------------------------------------------
# Persistence and index
# ---------------------------------------------------------------------------

def output_dir() -> Path:
    d = Path(getattr(config, "SLOTS_OUTPUT_DIR", str(HERE / "slots_out")))
    d.mkdir(parents=True, exist_ok=True)
    return d


def doc_path(cve_id: str) -> Path:
    return output_dir() / f"candidate_slots_{normalize_cve_id(cve_id)}.json"


def save_doc(doc: Dict[str, Any]) -> Path:
    p = doc_path(doc["cve"])
    _atomic_write_text(p, json.dumps(doc, indent=2, sort_keys=True,
                                     ensure_ascii=False))
    _update_index(doc)
    return p


def _index_path() -> Path:
    return output_dir() / "_index.json"


def _update_index(doc: Dict[str, Any]) -> None:
    with _INDEX_LOCK:
        idx = load_index()
        idx["generated"][doc["cve"]] = {
            "file": doc_path(doc["cve"]).name,
            "generated_at": doc["generated_at"],
            "content_sha256": doc["content_sha256"],
            "stratum": doc["stratum"]["stratum"],
            "primary_cwe": doc["metadata"]["primary_cwe"],
        }
        _atomic_write_text(_index_path(),
                           json.dumps(idx, indent=2, sort_keys=True))


def load_index() -> Dict[str, Any]:
    p = _index_path()
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - corrupted index restarts empty
            pass
    return {"generated": {}}


def load_doc(cve_id: str) -> Dict[str, Any]:
    p = doc_path(cve_id)
    if not p.exists():
        raise SlotGenError(f"no generated document for {normalize_cve_id(cve_id)}")
    return json.loads(p.read_text(encoding="utf-8"))


def generate_and_save(cve_id: str,
                      record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    doc = build_cve_slots(cve_id, record=record)
    save_doc(doc)
    return doc
