#!/usr/bin/env python3
"""FastAPI router for BF-chain browsing and identicality analytics.

Endpoints:
    GET  /chains/ui                    web interface (browser + dashboard)
    GET  /chains/list                  cumulative chains files present
    GET  /chains/cve/{cve}             one CVE's cumulative chains document
    GET  /chains/cve/{cve}/download    the same as a file download
    GET  /chains/identicality          batch identicality metrics (JSON; the
                                       dashboard's data source)
    POST /chains/generate              generate a chain now from the stored
                                       candidate-slots document of a CVE
"""

import json
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

import chain_generation as cg
import identicality as idn
import slot_generation as sg
import ui_common

router = APIRouter(prefix="/chains", tags=["bf-chains"])


class ChainGenerateRequest(BaseModel):
    cve: str
    repeat: int = 1
    mock: bool = False


@router.get("/list")
def list_chains():
    rows = []
    for p in sorted(cg.chains_dir().glob("cve-*-chains.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        rows.append({
            "cve": p.name[: -len("-chains.json")].upper(),
            "file": p.name,
            "n_groups": len(data),
            "n_chains": sum(len(g.get("chains", [])) for g in data),
        })
    return {"count": len(rows), "rows": rows}


@router.get("/cve/{cve_id}")
def get_chains(cve_id: str):
    p = cg.chains_path(cve_id.upper())
    if not p.exists():
        raise HTTPException(404, f"no chains file for {cve_id}")
    return json.loads(p.read_text(encoding="utf-8"))


@router.get("/cve/{cve_id}/download")
def download_chains(cve_id: str):
    p = cg.chains_path(cve_id.upper())
    if not p.exists():
        raise HTTPException(404, f"no chains file for {cve_id}")
    return FileResponse(p, media_type="application/json", filename=p.name)


@router.get("/identicality")
def identicality_batch(cve: Optional[str] = None, exclude_mock: int = 0):
    cves = [c for c in (cve or "").split(",") if c] or None
    return idn.batch_metrics(cg.chains_dir(), cves=cves,
                             include_mock=not bool(exclude_mock))


@router.post("/generate")
def generate_now(req: ChainGenerateRequest):
    """Generate chain(s) for a CVE from its stored candidate-slots document
    (generate that first at /slots/generate if absent)."""
    try:
        slot_path = sg.doc_path(req.cve)
    except sg.SlotGenError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not slot_path.exists():
        raise HTTPException(404, f"no candidate-slots document for "
                                 f"{req.cve}; generate it at /slots first")
    repeat = max(1, min(int(req.repeat), 50))
    results = []
    for _ in range(repeat):
        try:
            results.append(cg.generate_and_append(slot_path, mock=req.mock))
        except cg.ChainGenError as exc:
            raise HTTPException(502, str(exc)) from exc
    return {"runs": results}


class EvidenceGenRequest(BaseModel):
    cve: str
    rounds: int = 1
    mock: bool = False


@router.post("/generate_evidence")
def generate_evidence_now(req: EvidenceGenRequest):
    """Generate BF chain(s) for a CVE directly from evidence (the second
    chain path), storing each run in the cumulative evidence-chains file."""
    import evidence_chain as ec
    rounds = max(1, min(int(req.rounds), 50))
    runs = []
    for _ in range(rounds):
        try:
            runs.append(ec.generate_and_append(req.cve, mock=req.mock))
        except ec.EvidenceChainError as exc:
            raise HTTPException(502, str(exc)) from exc
    return {"runs": runs}


@router.get("/cross_similarity")
def cross_similarity(source: str = "all-chains"):
    """Per-CVE similarity between the pinned slots-based chain and the pinned
    evidence-based chain (modal-then-medoid pinning; structural similarity S
    with per-axis agreement). `source` is all-chains or pinned-fill."""
    import config
    import identicality as idn
    import pinning
    from pathlib import Path as _P
    cdir = _P(getattr(config, "CHAINS_OUTPUT_DIR", "chains_out"))
    edir = _P(getattr(config, "EVIDENCE_CHAINS_OUTPUT_DIR",
                      "evidence_chains_out"))
    if not cdir.exists() or not edir.exists():
        raise HTTPException(404, "need both a slots-chains dir and an "
                                 "evidence-chains dir")
    ev = {}
    for q in edir.glob("*-evidence-chains.json"):
        stem = q.name[:-len("-evidence-chains.json")]
        ev[stem.upper() if stem.upper().startswith("CVE-")
           else "CVE-" + stem.upper()] = q
    pairs, pins = [], []
    for sp in sorted(cdir.glob("*-chains.json")):
        if sp.name.endswith("-evidence-chains.json"):
            continue
        stem = sp.name[:-len("-chains.json")]
        cve = stem.upper() if stem.upper().startswith("CVE-")             else "CVE-" + stem.upper()
        ep = ev.get(cve)
        if ep is None:
            continue
        try:
            sgrp = json.loads(sp.read_text(encoding="utf-8"))
            egrp = json.loads(ep.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        spin = pinning.pin_chain_group_file(sgrp)
        epin = pinning.pin_chain_group_file(egrp)
        if spin is None or epin is None:
            continue
        pairs.append({"cve": cve, "chain_slots": spin["pinned_chain"],
                      "chain_evidence": epin["pinned_chain"]})
        pins.append({"cve": cve, "slots_pin_method": spin["method"],
                     "slots_modal_share": spin["modal_share"],
                     "evidence_pin_method": epin["method"],
                     "evidence_modal_share": epin["modal_share"]})
    result = idn.cross_path_batch(pairs)
    result["pins"] = pins
    return result

@router.get("/ui", response_class=HTMLResponse)
def chains_ui():
    """The single-page frontend, opened on the chains view (view layer)."""
    return ui_common.spa_page("chains", "chains")
