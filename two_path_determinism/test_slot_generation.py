#!/usr/bin/env python3
"""Tests for slot_generation.py and slots_api.py.

Offline by design: record retrieval is exercised through SLOTS_CORPUS_DIR
pointed at a local fixture tree, so no test touches the network.

Run:  python -m pytest test_slot_generation.py -q
"""

import json
from pathlib import Path

import pytest

import config
import slot_generation as sg

FIXTURE_RECORD = {
    "cveMetadata": {
        "cveId": "CVE-2099-1234",
        "state": "PUBLISHED",
        "datePublished": "2099-01-02T00:00:00Z",
        "dateUpdated": "2099-01-03T00:00:00Z",
        "assignerShortName": "testcna",
    },
    "containers": {
        "cna": {
            "title": "Test heap overflow",
            "descriptions": [
                {"lang": "en",
                 "value": ("A heap buffer overflow in the parser allows a "
                           "remote attacker to write past the end of an "
                           "allocated buffer via a crafted input file, "
                           "leading to memory corruption.")}
            ],
            "problemTypes": [
                {"descriptions": [{"cweId": "CWE-787", "lang": "en",
                                   "description": "Out-of-bounds Write"}]}
            ],
            "references": [{"url": "https://example.org/advisory"}],
            "affected": [{"vendor": "testvendor", "product": "testproduct"}],
        }
    },
}


@pytest.fixture()
def corpus(tmp_path, monkeypatch):
    rel = sg.corpus_relpath("CVE-2099-1234")
    p = tmp_path / "cves" / rel
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps(FIXTURE_RECORD), encoding="utf-8")
    monkeypatch.setattr(config, "SLOTS_CORPUS_DIR",
                        str(tmp_path / "cves"), raising=False)
    return tmp_path


@pytest.fixture()
def outdir(tmp_path, monkeypatch):
    d = tmp_path / "slots_out"
    monkeypatch.setattr(config, "SLOTS_OUTPUT_DIR", str(d), raising=False)
    return d


def test_normalize_and_reject_bad_ids():
    assert sg.normalize_cve_id(" cve-2014-0160 ") == "CVE-2014-0160"
    for bad in ("CVE-14-0160", "2014-0160", "CVE-2014-16", "DROP TABLE"):
        with pytest.raises(sg.SlotGenError):
            sg.normalize_cve_id(bad)


def test_corpus_relpath_bucket_scheme():
    assert sg.corpus_relpath("CVE-2014-0160") == "2014/0xxx/CVE-2014-0160.json"
    assert sg.corpus_relpath("CVE-2021-21834") == "2021/21xxx/CVE-2021-21834.json"
    assert sg.corpus_relpath("CVE-2024-1000123") == "2024/1000xxx/CVE-2024-1000123.json"


def test_registry_loads_pinned_22_slots():
    reg = sg.load_registry()
    assert len(reg["slots"]) == 22
    ids = {s["id"] for s in reg["slots"]}
    assert {"W1", "W2", "C1", "L1"} <= ids


def test_stratum_assignment_matches_selection_rules():
    xw = sg.load_crosswalk()
    assert sg.assign_stratum("CWE-787", xw) == {
        "stratum": "S2", "stratum_reason": "_MEM"}
    assert sg.assign_stratum("CWE-79", xw)["stratum"] == "S1"
    assert sg.assign_stratum("CWE-190", xw)["stratum"] == "S3"
    assert sg.assign_stratum("CWE-862", xw) == {
        "stratum": "S4a", "stratum_reason": "cwe-not-in-current-bf-scope"}
    assert sg.assign_stratum("", xw) == {
        "stratum": "S4b", "stratum_reason": "no-usable-cwe"}


def test_build_doc_offline_and_placeholders(corpus):
    doc = sg.build_cve_slots("CVE-2099-1234")
    assert doc["cve"] == "CVE-2099-1234"
    assert doc["stratum"]["stratum"] == "S2"  # CWE-787 -> _MEM
    assert doc["metadata"]["primary_cwe"] == "CWE-787"
    assert doc["metadata"]["retrieval"]["source"].startswith("local:")
    free = [s for s in doc["slots"] if s["classification"] == "FREE"]
    assert free and all(s["value"] == "sTODO_UNMAPPED" for s in free)
    derived = [s for s in doc["slots"] if s["classification"] == "DERIVED"]
    assert derived and all("sTODO_" in s["value"] for s in derived)


def test_determinism_content_hash_stable(corpus):
    d1 = sg.build_cve_slots("CVE-2099-1234")
    d2 = sg.build_cve_slots("CVE-2099-1234")
    assert d1["content_sha256"] == d2["content_sha256"]


def test_identity_mismatch_rejected(corpus):
    rec = json.loads(json.dumps(FIXTURE_RECORD))
    rec["cveMetadata"]["cveId"] = "CVE-2099-9999"
    with pytest.raises(sg.SlotGenError):
        sg.build_cve_slots("CVE-2099-1234", record=rec)


def test_save_load_and_index(corpus, outdir):
    doc = sg.generate_and_save("CVE-2099-1234")
    assert sg.doc_path("CVE-2099-1234").exists()
    idx = sg.load_index()["generated"]
    assert "CVE-2099-1234" in idx
    assert idx["CVE-2099-1234"]["content_sha256"] == doc["content_sha256"]
    again = sg.load_doc("CVE-2099-1234")
    assert again["content_sha256"] == doc["content_sha256"]


def test_router_endpoints(corpus, outdir):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import slots_api

    app = FastAPI()
    app.include_router(slots_api.router)
    c = TestClient(app)

    r = c.post("/slots/generate", json={"cve": "CVE-2099-1234"})
    assert r.status_code == 200 and r.json()["stratum"]["stratum"] == "S2"

    r = c.get("/slots/cve/CVE-2099-1234")
    assert r.status_code == 200

    r = c.get("/slots/cve/CVE-2099-1234/download")
    assert r.status_code == 200
    assert "candidate_slots_CVE-2099-1234.json" in r.headers.get(
        "content-disposition", "")

    r = c.get("/slots/cve/CVE-1999-0001")
    assert r.status_code == 404

    r = c.post("/slots/generate", json={"cve": "not-a-cve"})
    assert r.status_code == 400

    r = c.get("/slots/preselected?limit=5")
    j = r.json()
    assert r.status_code == 200 and j["total"] == 1000 and len(j["rows"]) == 5

    r = c.get("/slots/generated")
    assert r.status_code == 200 and r.json()["count"] >= 1

    r = c.get("/slots/ui")
    assert r.status_code == 200 and "Candidate Slots" in r.text
