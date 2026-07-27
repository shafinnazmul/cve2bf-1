#!/usr/bin/env python3
"""Reconcile the on-disk stores with their tracking indexes.

The stored files are the source of truth; the indexes are rebuilt from them.
A file that fails its prerequisites (unreadable JSON, wrong document type,
identity mismatch with its file name, or a CVE outside the pinned draw list)
is reported and, when purging is enabled, moved to a quarantine folder or
deleted. Reconciliation never creates or modifies a data document: content
comes only from the generation steps, which fetch real CVE records.
"""

import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import config
import slot_generation as sg
import slot_filling as sf

CVE_IN_NAME = re.compile(r"(CVE-\d{4}-\d{4,7})", re.IGNORECASE)

QUARANTINE_DIRNAME = "_purged"


def _log_line(directory: Path, record: Dict[str, Any]) -> None:
    record["at"] = datetime.now(timezone.utc).isoformat()
    with open(directory / "reconcile_log.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def _dispose(path: Path, delete: bool) -> str:
    """Quarantine (default) or delete an invalid file."""
    if delete:
        path.unlink()
        return "deleted"
    q = path.parent / QUARANTINE_DIRNAME
    q.mkdir(parents=True, exist_ok=True)
    target = q / path.name
    n = 1
    while target.exists():
        target = q / f"{path.stem}.{n}{path.suffix}"
        n += 1
    shutil.move(str(path), str(target))
    return f"quarantined:{target.name}"


def _draw_set() -> set:
    return {sg.normalize_cve_id(r["cve_id"]) for r in sg.load_draw_list()}


# ---------------------------------------------------------------------------
# Candidate-slot forms and their index (_index.json)
# ---------------------------------------------------------------------------

def check_slot_file(path: Path, draw: set) -> List[str]:
    """The prerequisite failures of one candidate-slots file (empty = valid)."""
    problems = []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [f"unreadable JSON: {exc}"]
    if doc.get("document_type") != "cve_candidate_slots_instantiation":
        problems.append("wrong document_type")
    cve = str(doc.get("cve") or "")
    m = CVE_IN_NAME.search(path.name)
    name_cve = m.group(1).upper() if m else None
    if not name_cve:
        problems.append("file name carries no CVE id")
    try:
        cve = sg.normalize_cve_id(cve)
    except sg.SlotGenError:
        problems.append(f"invalid CVE id in document: {cve!r}")
        return problems
    if name_cve and cve != name_cve:
        problems.append(f"identity mismatch: file {name_cve}, document {cve}")
    if cve not in draw:
        problems.append("CVE is not in the draw list (unknown to this "
                        "experiment)")
    return problems


def reconcile_slots(apply: bool = True, purge: bool = False,
                    delete: bool = False) -> Dict[str, Any]:
    """Rebuild slots_out/_index.json from the files on disk."""
    d = sg.output_dir()
    draw = _draw_set()
    old = sg.load_index().get("generated", {})
    new_generated: Dict[str, Any] = {}
    invalid, valid = [], []

    for p in sorted(d.glob("candidate_slots_CVE-*.json")):
        problems = check_slot_file(p, draw)
        if problems:
            action = "reported"
            if purge and apply:
                action = _dispose(p, delete)
                _log_line(d, {"kind": "slot", "file": p.name,
                              "problems": problems, "action": action})
            invalid.append({"file": p.name, "problems": problems,
                            "action": action})
            continue
        doc = json.loads(p.read_text(encoding="utf-8"))
        cve = sg.normalize_cve_id(doc["cve"])
        new_generated[cve] = {
            "file": p.name,
            "generated_at": doc.get("generated_at"),
            "content_sha256": doc.get("content_sha256"),
            "stratum": (doc.get("stratum") or {}).get("stratum"),
            "primary_cwe": (doc.get("metadata") or {}).get("primary_cwe"),
        }
        valid.append(cve)

    added = sorted(set(new_generated) - set(old))
    removed = sorted(set(old) - set(new_generated))
    report = {
        "store": str(d),
        "files_valid": len(valid),
        "files_invalid": len(invalid),
        "invalid": invalid,
        "index_entries_before": len(old),
        "index_entries_after": len(new_generated),
        "index_added": added,
        "index_removed": removed,
        "applied": bool(apply),
    }
    if apply:
        sg._atomic_write_text(
            d / "_index.json",
            json.dumps({"generated": new_generated}, indent=2,
                       sort_keys=True))
        _log_line(d, {"kind": "index", "added": added, "removed": removed,
                      "invalid_files": [i["file"] for i in invalid]})
    return report


# ---------------------------------------------------------------------------
# Fill runs and their index (_fills_index.json)
# ---------------------------------------------------------------------------

def check_fill_file(path: Path, draw: set) -> List[str]:
    problems = []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [f"unreadable JSON: {exc}"]
    cve = str(doc.get("cve") or "")
    try:
        cve = sg.normalize_cve_id(cve)
    except sg.SlotGenError:
        return [f"invalid CVE id in document: {cve!r}"]
    m = CVE_IN_NAME.search(path.name)
    if m and m.group(1).upper() != cve:
        problems.append(f"identity mismatch: file {m.group(1).upper()}, "
                        f"document {cve}")
    if cve not in draw:
        problems.append("CVE is not in the draw list (unknown to this "
                        "experiment)")
    if not (doc.get("fill") or {}).get("run_id"):
        problems.append("missing fill.run_id")
    return problems


def reconcile_fills(apply: bool = True, purge: bool = False,
                    delete: bool = False) -> Dict[str, Any]:
    """Rebuild slots_filled/_fills_index.json from the files on disk."""
    d = sf.fills_dir()
    draw = _draw_set()
    old = sf.load_index().get("runs", {})
    runs: Dict[str, Any] = {}
    invalid = []

    for p in sorted(d.glob("filled_*.json")):
        problems = check_fill_file(p, draw)
        if problems:
            action = "reported"
            if purge and apply:
                action = _dispose(p, delete)
                _log_line(d, {"kind": "fill", "file": p.name,
                              "problems": problems, "action": action})
            invalid.append({"file": p.name, "problems": problems,
                            "action": action})
            continue
        doc = json.loads(p.read_text(encoding="utf-8"))
        fill = doc.get("fill") or {}
        run_id = fill.get("run_id")
        runs[run_id] = {
            "cve": doc["cve"],
            "file": p.name,
            "filled_at": fill.get("filled_at"),
            "model": fill.get("model"),
            "temperature": fill.get("temperature"),
            "domain_check_failures": sorted(
                k for k, v in (fill.get("domain_checks") or {}).items()
                if v != "pass"),
            "stratum": (doc.get("stratum") or {}).get("stratum"),
        }

    added = sorted(set(runs) - set(old))
    removed = sorted(set(old) - set(runs))
    report = {
        "store": str(d),
        "files_valid": len(runs),
        "files_invalid": len(invalid),
        "invalid": invalid,
        "index_entries_before": len(old),
        "index_entries_after": len(runs),
        "index_added": added,
        "index_removed": removed,
        "applied": bool(apply),
    }
    if apply:
        sf._atomic_write_text(d / "_fills_index.json",
                              json.dumps({"runs": runs}, indent=2,
                                         sort_keys=True))
        _log_line(d, {"kind": "index", "added": added, "removed": removed,
                      "invalid_files": [i["file"] for i in invalid]})
    return report


def reconcile_all(apply: bool = True, purge: bool = False,
                  delete: bool = False) -> Dict[str, Any]:
    return {"slots": reconcile_slots(apply=apply, purge=purge, delete=delete),
            "fills": reconcile_fills(apply=apply, purge=purge, delete=delete)}
