#!/usr/bin/env python3
"""Tests for chain_generation.py, identicality.py, and chains_api.py.

Offline by design: model calls are replaced by monkeypatching or the
built-in mock mode, so no test touches the network or the vLLM endpoint.

Run:  python -m pytest test_chain_identicality.py -q
"""

import copy
import json
from pathlib import Path

import pytest

import chain_generation as cg
import config
import identicality as idn

SLOT_DOC_V1 = {
    "document_type": "cve_candidate_slots_instantiation",
    "cve": "CVE-2099-1234",
    "content_sha256": "aaa",
    "metadata": {"title": "t", "description": "heap overflow in parser",
                 "cwes": ["CWE-787"], "references": ["https://x.example"],
                 "primary_cwe": "CWE-787", "retrieval": {}},
    "stratum": {"stratum": "S2", "stratum_reason": "_MEM"},
    "provenance": {},
    "slots": [
        {"id": "C1", "value": "sTODO_UNMAPPED"},
        {"id": "W1", "value": "sTODO_UNMAPPED"},
        {"id": "W9", "value": "sTODO_UNMAPPED"},
    ],
}
# v2 differs in one populated axis value -> a different slot-matrix group
SLOT_DOC_V2 = copy.deepcopy(SLOT_DOC_V1)
SLOT_DOC_V2["slots"][0]["value"] = "3"

CHAIN_A = {
    "cve": "CVE-2099-1234",
    "weaknesses": [
        {"step": 1, "class": "MUS", "cause": "Wrong Size",
         "operation": "Write", "consequence": "Buffer Overflow",
         "is_final": True}],
    "failures": [{"class": "MEM"}],
}
CHAIN_B = {
    "cve": "CVE-2099-1234",
    "weaknesses": [
        {"step": 1, "class": "MUS", "cause": "Wrong Size",
         "operation": "Read", "consequence": "Buffer Over-Read",
         "is_final": True}],
    "failures": [{"class": "MEM"}],
}


@pytest.fixture()
def outdir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CHAINS_OUTPUT_DIR",
                        str(tmp_path / "chains_out"), raising=False)
    return tmp_path


def write_doc(tmp_path, doc, name):
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# slot-matrix and grouping
# ---------------------------------------------------------------------------

def test_matrix_and_key_stability():
    m1 = cg.slot_matrix(SLOT_DOC_V1)
    assert m1 == {"C1": "sTODO_UNMAPPED", "W1": "sTODO_UNMAPPED",
                  "W9": "sTODO_UNMAPPED"}
    k1 = cg.matrix_key("CVE-2099-1234", m1)
    assert k1 == cg.matrix_key("CVE-2099-1234", dict(reversed(list(m1.items()))))
    assert k1 != cg.matrix_key("CVE-2099-1234", cg.slot_matrix(SLOT_DOC_V2))


def test_cumulative_evolution_matches_task_example(outdir, tmp_path,
                                                   monkeypatch):
    """Reproduces the task's run-1 to run-4 evolution: v1, v2, v1, v2."""
    fixed = [CHAIN_A, CHAIN_B, CHAIN_A, CHAIN_B]
    calls = {"n": 0}

    def fake_generate(doc, **kw):
        c = fixed[calls["n"]]
        calls["n"] += 1
        return {"chain": copy.deepcopy(c),
                "run": {"mock": False, "chain_sha256": str(calls["n"]),
                        "generated_at": "t"}}
    monkeypatch.setattr(cg, "generate_chain", fake_generate)

    p1 = write_doc(tmp_path, SLOT_DOC_V1, "v1.json")
    p2 = write_doc(tmp_path, SLOT_DOC_V2, "v2.json")

    r1 = cg.generate_and_append(p1)          # run-1
    data = cg.load_chains_file("CVE-2099-1234")
    assert len(data) == 1 and len(data[0]["chains"]) == 1

    cg.generate_and_append(p2)               # run-2
    data = cg.load_chains_file("CVE-2099-1234")
    assert len(data) == 2
    assert [len(g["chains"]) for g in data] == [1, 1]

    cg.generate_and_append(p1)               # run-3
    data = cg.load_chains_file("CVE-2099-1234")
    g1 = next(g for g in data if g["matrix_key"] == r1["matrix_key"])
    assert len(g1["chains"]) == 2            # v1 group grew

    cg.generate_and_append(p2)               # run-4
    data = cg.load_chains_file("CVE-2099-1234")
    assert sorted(len(g["chains"]) for g in data) == [2, 2]
    assert all("slot-matrix" in g and "chains" in g for g in data)
    assert cg.chains_path("CVE-2099-1234").name == "cve-2099-1234-chains.json"


def test_mock_generation_is_deterministic_and_flagged(outdir, tmp_path):
    p1 = write_doc(tmp_path, SLOT_DOC_V1, "v1.json")
    a = cg.generate_and_append(p1, mock=True)
    b = cg.generate_and_append(p1, mock=True)
    assert a["mock"] and b["mock"]
    assert a["chain_sha256"] == b["chain_sha256"]  # mock determinism
    data = cg.load_chains_file("CVE-2099-1234")
    assert all(e["run"]["mock"] for e in data[0]["chains"])


def test_rejects_non_slot_document(tmp_path):
    p = write_doc(tmp_path, {"document_type": "other"}, "bad.json")
    with pytest.raises(cg.ChainGenError):
        cg.load_slot_doc(p)


# ---------------------------------------------------------------------------
# identicality metrics
# ---------------------------------------------------------------------------

def test_identical_chains_score_perfectly():
    m = idn.group_metrics([CHAIN_A, copy.deepcopy(CHAIN_A), CHAIN_A])
    assert m["exact_determinism_D"] == 1.0
    assert m["structural_similarity_S"] == 1.0
    assert m["n_variants"] == 1 and m["modal_share"] == 1.0
    assert m["normalized_entropy"] == 0.0
    assert all(v == 1.0 for v in m["per_axis_agreement"].values())


def test_partial_agreement_scores_between_zero_and_one():
    m = idn.group_metrics([CHAIN_A, CHAIN_B])
    assert m["exact_determinism_D"] == 0.0
    # 1 weakness, 5 fields: class, cause, is_final agree (3); failures 1/1
    assert abs(m["structural_similarity_S"] - (3 + 1) / (5 + 1)) < 1e-9
    pa = m["per_axis_agreement"]
    assert pa["chain_length"] == 1.0 and pa["failure_set"] == 1.0
    assert pa["sink_operation"] == 0.0 and pa["sink_cause"] == 1.0
    assert m["n_variants"] == 2 and m["modal_share"] == 0.5
    assert m["normalized_entropy"] == 1.0


def test_group_of_one_is_not_scored():
    assert idn.group_metrics([CHAIN_A]) is None


def test_alignment_handles_different_lengths():
    long_chain = copy.deepcopy(CHAIN_A)
    long_chain["weaknesses"].insert(0, {
        "step": 0, "class": "DVL", "cause": "Missing Code",
        "operation": "Validate", "consequence": "Invalid Data",
        "is_final": False})
    s = idn.structural_similarity(CHAIN_A, long_chain)
    # 5 matched fields of the shared weakness + 1 failure over 5*2 + 1
    assert abs(s - 6 / 11) < 1e-9


def test_batch_separates_mock_and_writes_outputs(outdir, tmp_path):
    p1 = write_doc(tmp_path, SLOT_DOC_V1, "v1.json")
    for _ in range(3):
        cg.generate_and_append(p1, mock=True)
    res = idn.batch_metrics(cg.chains_dir())
    assert res["n_scored_groups"] == 1 and res["groups"][0]["mock"] is True
    assert res["groups"][0]["exact_determinism_D"] == 1.0
    res2 = idn.batch_metrics(cg.chains_dir(), include_mock=False)
    assert res2["n_scored_groups"] == 0
    oj, oc = tmp_path / "r.json", tmp_path / "r.csv"
    idn.write_outputs(res, out_json=oj, out_csv=oc)
    assert json.loads(oj.read_text())["n_scored_groups"] == 1
    assert "exact_determinism_D" in oc.read_text().splitlines()[0]


def test_wilson_interval_sane():
    lo, hi = idn.wilson_interval(3, 3)
    assert 0.29 < lo < 0.45 and hi == 1.0
    assert idn.wilson_interval(0, 0) == (0.0, 1.0)


# ---------------------------------------------------------------------------
# router
# ---------------------------------------------------------------------------

def test_chains_router(outdir, tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import chains_api
    import slot_generation as sg

    # store a slot doc so /chains/generate can find it
    monkeypatch.setattr(config, "SLOTS_OUTPUT_DIR",
                        str(tmp_path / "slots_out"), raising=False)
    doc = copy.deepcopy(SLOT_DOC_V1)
    doc["generated_at"] = "t"
    sg.save_doc(doc)

    app = FastAPI()
    app.include_router(chains_api.router)
    c = TestClient(app)

    r = c.post("/chains/generate",
               json={"cve": "CVE-2099-1234", "repeat": 2, "mock": True})
    assert r.status_code == 200 and len(r.json()["runs"]) == 2

    r = c.get("/chains/list")
    assert r.status_code == 200 and r.json()["count"] == 1

    r = c.get("/chains/cve/CVE-2099-1234")
    assert r.status_code == 200 and len(r.json()[0]["chains"]) == 2

    r = c.get("/chains/cve/CVE-2099-1234/download")
    assert "cve-2099-1234-chains.json" in r.headers.get(
        "content-disposition", "")

    r = c.get("/chains/identicality")
    j = r.json()
    assert r.status_code == 200 and j["n_scored_groups"] == 1

    r = c.get("/chains/cve/CVE-1999-0001")
    assert r.status_code == 404

    r = c.get("/chains/ui")
    assert r.status_code == 200 and "Identicality" in r.text


def test_chain_evidence_reaches_prompt_and_run(tmp_path, monkeypatch):
    """Non-mock generation includes the evidence bundle in the prompt and
    records the evidence condition in the stored run (offline: gatherer and
    transport both stubbed)."""
    import config
    import chain_generation as cg
    import llm_client as L

    monkeypatch.setattr(config, "CHAINS_OUTPUT_DIR",
                        str(tmp_path / "chains_out"), raising=False)
    monkeypatch.setattr(config, "CHAIN_USE_EVIDENCE", True, raising=False)

    def fake_gather(cve, md, use, log=None):
        assert use is True
        return ("  advisory_text:\n  CHAIN-FAKE-ADV\n",
                {"evidence_used": True, "fetched": True,
                 "evidence_sha256": "e" * 64})

    monkeypatch.setattr(cg.evidence_context, "gather", fake_gather)
    seen = {}

    def fake_llm(prompt, **kw):
        seen["prompt"] = prompt
        return {"weaknesses": [{"step": 1, "class": "MUS",
                                "cause": "Wrong Size", "operation": "Write",
                                "consequence": "Buffer Overflow",
                                "is_final": True}],
                "failures": ["IEX"]}

    monkeypatch.setattr(L, "call_llm", fake_llm)
    import copy as _copy
    doc = _copy.deepcopy(SLOT_DOC_V1)
    doc["cve"] = "CVE-2099-4242"
    entry = cg.generate_chain(doc, mock=False, verify=False)
    assert "CHAIN-FAKE-ADV" in seen["prompt"]
    assert "FETCHED EVIDENCE" in seen["prompt"]
    assert entry["run"]["evidence"]["fetched"] is True


def test_mock_generation_skips_evidence(tmp_path, monkeypatch):
    import config
    import chain_generation as cg
    monkeypatch.setattr(config, "CHAINS_OUTPUT_DIR",
                        str(tmp_path / "chains_out"), raising=False)
    called = {"n": 0}
    def boom(*a, **k):
        called["n"] += 1
        raise AssertionError("gather must not run in mock mode")
    monkeypatch.setattr(cg.evidence_context, "gather", boom)
    import copy as _copy
    doc = _copy.deepcopy(SLOT_DOC_V1)
    doc["cve"] = "CVE-2099-4243"
    entry = cg.generate_chain(doc, mock=True)
    assert called["n"] == 0
    assert entry["run"]["evidence"]["evidence_used"] is False
