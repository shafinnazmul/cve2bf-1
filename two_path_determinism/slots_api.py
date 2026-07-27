#!/usr/bin/env python3
"""FastAPI router for per-CVE candidate-slots generation and browsing.

Mounted by app.py with two lines (import + include_router), keeping the base
application untouched otherwise. Endpoints:

    GET  /slots/ui                      the web interface
    POST /slots/generate                {"cve": "CVE-YYYY-NNNN"} -> generate + persist
    GET  /slots/cve/{cve_id}            the stored per-CVE document (404 if absent)
    GET  /slots/cve/{cve_id}/download   the stored document as a file download
    GET  /slots/preselected             the 1000 preselected CVEs, paginated,
                                        with generated-status flags
    GET  /slots/generated               the index of generated documents
"""

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

import slot_generation as sg
import ui_common

router = APIRouter(prefix="/slots", tags=["candidate-slots"])


class SlotGenerateRequest(BaseModel):
    cve: str


@router.post("/generate")
def generate(req: SlotGenerateRequest):
    """Generate the per-CVE candidate-slots document and persist it."""
    try:
        return sg.generate_and_save(req.cve)
    except sg.SlotGenError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/cve/{cve_id}")
def get_doc(cve_id: str):
    try:
        return sg.load_doc(cve_id)
    except sg.SlotGenError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/cve/{cve_id}/download")
def download_doc(cve_id: str):
    try:
        path = sg.doc_path(cve_id)
    except sg.SlotGenError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not path.exists():
        raise HTTPException(status_code=404,
                            detail=f"no generated document for {cve_id}")
    return FileResponse(path, media_type="application/json",
                        filename=path.name)


@router.get("/preselected")
def preselected(offset: int = 0, limit: int = 100, stratum: str = ""):
    """The 1000 preselected CVEs (draw_list.csv), paginated, each flagged
    with whether its per-CVE document has been generated."""
    rows = sg.load_draw_list()
    if stratum:
        rows = [r for r in rows if r["stratum"] == stratum]
    total = len(rows)
    idx = sg.load_index()["generated"]
    page = []
    for r in rows[offset:offset + max(0, min(limit, 1000))]:
        r = dict(r)
        r["generated"] = r["cve_id"] in idx
        page.append(r)
    return {"total": total, "offset": offset, "limit": limit,
            "generated_count": sum(1 for r in rows if r["cve_id"] in idx),
            "rows": page}


@router.get("/generated")
def generated():
    idx = sg.load_index()["generated"]
    rows = [dict(cve=k, **v) for k, v in sorted(idx.items())]
    return {"count": len(rows), "rows": rows}


# ---------------------------------------------------------------------------
# Web interface
# ---------------------------------------------------------------------------

@router.get("/ui", response_class=HTMLResponse)
def slots_ui():
    """The single-page frontend, opened on the slots view (view layer)."""
    return ui_common.spa_page("slots", "slots")
