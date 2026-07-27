#!/usr/bin/env python3
"""FastAPI router for LLM slot filling.

Mounted by app.py with two lines. Endpoints:

    GET  /fill/ui                    the web interface
    POST /fill/generate              {"cve": "..."} -> fill one empty form
    POST /fill/batch                 {"cves": [...]} -> fill several, sequential
    GET  /fill/cve/{cve_id}          all fill runs recorded for one CVE
    GET  /fill/runs                  the fill-run index
    GET  /fill/run/{run_id}          one filled document
    GET  /fill/run/{run_id}/download the filled document as a file
"""

from typing import List

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

import slot_filling as sf
import slot_generation as sg
import ui_common

router = APIRouter(prefix="/fill", tags=["slot-filling"])

BATCH_CAP = 50


class FillRequest(BaseModel):
    cve: str


class FillBatchRequest(BaseModel):
    cves: List[str]


@router.post("/generate")
def fill_one(req: FillRequest):
    try:
        return sf.fill_and_save(req.cve)
    except (sf.FillError, sg.SlotGenError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/batch")
def fill_batch(req: FillBatchRequest):
    if not req.cves:
        raise HTTPException(status_code=400, detail="empty CVE list")
    if len(req.cves) > BATCH_CAP:
        raise HTTPException(status_code=400,
                            detail=f"batch capped at {BATCH_CAP} CVEs")
    results = []
    for cve in req.cves:
        try:
            filled = sf.fill_and_save(cve)
            results.append({"cve": filled["cve"], "status": "ok",
                            "run_id": filled["fill"]["run_id"],
                            "domain_check_failures": sorted(
                                k for k, v in
                                filled["fill"]["domain_checks"].items()
                                if v != "pass")})
        except (sf.FillError, sg.SlotGenError) as exc:
            results.append({"cve": cve, "status": "error",
                            "error": str(exc)})
    ok = sum(1 for r in results if r["status"] == "ok")
    return {"requested": len(req.cves), "ok": ok,
            "failed": len(req.cves) - ok, "results": results}


@router.get("/cve/{cve_id}")
def runs_for_cve(cve_id: str):
    try:
        return {"cve": sg.normalize_cve_id(cve_id),
                "runs": sf.runs_for(cve_id)}
    except sg.SlotGenError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/runs")
def all_runs():
    idx = sf.load_index()["runs"]
    rows = [dict(run_id=k, **v) for k, v in sorted(idx.items())]
    return {"count": len(rows), "rows": rows}


@router.get("/run/{run_id}")
def one_run(run_id: str):
    try:
        return sf.load_run(run_id)
    except sf.FillError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/run/{run_id}/download")
def download_run(run_id: str):
    try:
        p = sf.run_path(run_id)
    except sf.FillError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not p.exists():
        raise HTTPException(status_code=404, detail=f"no fill run {run_id}")
    return FileResponse(p, media_type="application/json", filename=p.name)


@router.get("/identicality")
def fill_identicality(cves: str = None, impact: bool = True):
    """Fill-level determinism metrics over the stored fill runs: whole-matrix
    agreement, per-slot stability, chance-corrected kappa, variant profile,
    and (with impact=true) the chain-impact association against the chains
    directory."""
    import config
    import identicality as idn
    from pathlib import Path as _P
    fills = _P(getattr(config, "FILL_OUTPUT_DIR", "slots_filled"))
    if not fills.exists():
        raise HTTPException(status_code=404,
                            detail=f"fills directory {fills} does not exist")
    chains = None
    if impact:
        cd = _P(getattr(config, "CHAINS_OUTPUT_DIR", "chains_out"))
        chains = cd if cd.exists() else None
    wanted = [c.strip() for c in cves.split(",") if c.strip()] if cves else None
    return idn.fill_batch_metrics(fills, chains_dir=chains, cves=wanted)

@router.get("/ui", response_class=HTMLResponse)
def fill_ui():
    """The single-page frontend, opened on the fill view (view layer)."""
    return ui_common.spa_page("fill", "fill")
