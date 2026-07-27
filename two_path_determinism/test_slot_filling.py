#!/usr/bin/env python3
"""Tests for slot_filling.py and fill_api.py.

Offline by design: the model transport is injected or monkeypatched with a
stub that returns a schema-valid answer object, so no test touches the
network or the real vLLM endpoint.

Run:  python -m pytest test_slot_filling.py -q
"""

import json

import pytest

import config
import slot_filling as sf
import slot_generation as sg

FIXTURE_RECORD = {
    "cveMetadata": {"cveId": "CVE-2099-1234", "state": "PUBLISHED",
                    "datePublished": "2099-01-02T00:00:00Z"},
    "containers": {"cna": {
        "title": "Test heap overflow",
        "descriptions": [{"lang": "en", "value": (
            "A heap buffer overflow in the parser allows a remote attacker "
            "to write past the end of an allocated buffer via a crafted "
            "input file, leading to memory corruption.")}],
        "problemTypes": [{"descriptions": [{"cweId": "CWE-787",
                                            "lang": "en",
                                            "description": "OOB Write"}]}],
        "references": [{"url": "https://example.org/advisory"}],
        "affected": [{"vendor": "testvendor", "product": "testproduct"}],
    }},
}

GOOD_ANSWERS = {
    "C1": 2, "C2": "single-chain", "C3": "Code Bug", "C4": ["IEX"],
    "W1": ["Validate", "Read"],
    "W5_root": "Code Bug", "W6_root": "Missing Code",
    "W8": ["Data Error", "Memory Corruption/Disclosure Final Error"],
    "W9": ["Wrong Value", "Buffer Over-Read"],
    "W10": [{"weakness_index": 1, "attribute_type": "Mechanism",
             "value": "Safelist"}],
    "W11": [{"weakness_index": 2, "attribute_type": "Address State",
             "value": "Heap"}],
    "rationale": "Heap overflow description; CWE-787 in record.",
}


def stub_transport(prompt, **kw):
    stub_transport.last = {"prompt": prompt, "kw": kw}
    return json.loads(json.dumps(GOOD_ANSWERS))


@pytest.fixture()
def env(tmp_path, monkeypatch):
    rel = sg.corpus_relpath("CVE-2099-1234")
    p = tmp_path / "cves" / rel
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps(FIXTURE_RECORD), encoding="utf-8")
    monkeypatch.setattr(config, "SLOTS_CORPUS_DIR", str(tmp_path / "cves"),
                        raising=False)
    monkeypatch.setattr(config, "SLOTS_OUTPUT_DIR",
                        str(tmp_path / "slots_out"), raising=False)
    monkeypatch.setattr(config, "FILL_OUTPUT_DIR",
                        str(tmp_path / "slots_filled"), raising=False)
    # offline discipline: the default fixture runs the record-metadata-only
    # condition; the evidence-path tests below monkeypatch the gatherer
    monkeypatch.setattr(config, "FILL_USE_EVIDENCE", False, raising=False)
    return tmp_path


def test_schema_is_registry_grounded():
    schema = sf.build_fill_schema(sg.load_registry())
    ops = schema["properties"]["W1"]["items"]["enum"]
    assert len(ops) == 26 and "Validate" in ops and "Deallocate" in ops
    assert "Buffer Overflow" in schema["properties"]["W9"]["items"]["enum"]
    assert schema["additionalProperties"] is False
    assert "W12" not in schema["required"]


def test_prompt_carries_evidence_and_no_answers(env):
    doc = sg.build_cve_slots("CVE-2099-1234")
    prompt = sf.build_fill_prompt(doc)
    assert "CVE-2099-1234" in prompt and "CWE-787" in prompt
    assert "heap buffer overflow" in prompt.lower()
    # clean-evidence invariant: the prompt never carries pre-filled taxa
    assert "sTODO_UNMAPPED" not in prompt
    assert "chain_links" not in prompt


def test_fill_document_writes_values_and_checks(env):
    filled = sf.fill_document("CVE-2099-1234", transport=stub_transport)
    by_id = {s["id"]: s for s in filled["slots"]}
    assert by_id["W1"]["value"] == ["Validate", "Read"]
    assert by_id["W1"]["value_status"] == "filled-by-model"
    assert by_id["C1"]["value"] == 2
    assert by_id["W5"]["value"] == {"root": "Code Bug"}
    # DERIVED slots stay rule-pending
    assert "sTODO_" in by_id["W2"]["value"]
    # programmatic C7 from the record
    assert by_id["C7"]["value"][0]["vendor"] == "testvendor"
    assert filled["fill"]["model"] == config.LLM_MODEL
    assert filled["document_type"] == "cve_candidate_slots_filled"


def test_domain_checks_flag_outside_values(env):
    bad = json.loads(json.dumps(GOOD_ANSWERS))
    bad["W1"] = ["Validate", "NotAnOperation"]
    bad["C1"] = 3  # also a length mismatch
    checks = sf.domain_check(bad, sg.load_registry())
    assert checks["W1"].startswith("outside-domain")
    assert "W1_length" in checks


def test_transport_receives_constrained_request(env):
    sf.fill_document("CVE-2099-1234", transport=stub_transport)
    kw = stub_transport.last["kw"]
    assert kw["schema_name"] == "bf_slot_fill"
    assert kw["temperature"] == float(config.FILL_TEMPERATURE)
    if config.LLM_CONSTRAINED:
        assert kw["json_schema"] is not None


def test_persistence_multiple_runs_coexist(env):
    a = sf.fill_and_save("CVE-2099-1234", transport=stub_transport)
    b = sf.fill_and_save("CVE-2099-1234", transport=stub_transport)
    runs = sf.runs_for("CVE-2099-1234")
    assert len(runs) == 2
    assert {a["fill"]["run_id"], b["fill"]["run_id"]} == \
        {r["run_id"] for r in runs}
    again = sf.load_run(a["fill"]["run_id"])
    assert again["cve"] == "CVE-2099-1234"


def test_run_id_validation_blocks_traversal():
    with pytest.raises(sf.FillError):
        sf.run_path("../etc/passwd")


def test_router_endpoints(env, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import fill_api

    orig_fill_and_save = sf.fill_and_save
    monkeypatch.setattr(fill_api.sf, "fill_and_save",
                        lambda cve: orig_fill_and_save(
                            cve, transport=stub_transport))

    app = FastAPI()
    app.include_router(fill_api.router)
    c = TestClient(app)

    r = c.post("/fill/generate", json={"cve": "CVE-2099-1234"})
    assert r.status_code == 200
    run_id = r.json()["fill"]["run_id"]

    r = c.post("/fill/batch", json={"cves": ["CVE-2099-1234", "bad-id"]})
    j = r.json()
    assert r.status_code == 200 and j["ok"] == 1 and j["failed"] == 1

    r = c.get("/fill/cve/CVE-2099-1234")
    assert r.status_code == 200 and len(r.json()["runs"]) >= 2

    r = c.get("/fill/runs")
    assert r.status_code == 200 and r.json()["count"] >= 2

    r = c.get(f"/fill/run/{run_id}")
    assert r.status_code == 200

    r = c.get(f"/fill/run/{run_id}/download")
    assert r.status_code == 200

    r = c.get("/fill/run/CVE-2099-9999_20990101T000000Z_deadbeef")
    assert r.status_code == 404

    r = c.post("/fill/batch", json={"cves": []})
    assert r.status_code == 400

    r = c.get("/fill/ui")
    assert r.status_code == 200 and "Slot Filling" in r.text


def test_fill_records_evidence_condition_off(env):
    filled = sf.fill_document("CVE-2099-1234", transport=stub_transport)
    ev = filled["fill"]["evidence"]
    assert ev["evidence_used"] is False


def test_fill_evidence_reaches_prompt_and_provenance(env, monkeypatch):
    import evidence_context

    def fake_gather(cve, md, use, log=None):
        assert use is True
        return ("  advisory_text:\n  FAKE-ADVISORY-9Z\n  patch_diff:\n"
                "  FAKE-PATCH-9Z\n",
                {"evidence_used": True, "fetched": True,
                 "evidence_sha256": "f" * 64})

    monkeypatch.setattr(config, "FILL_USE_EVIDENCE", True, raising=False)
    monkeypatch.setattr(sf.evidence_context, "gather", fake_gather)
    seen = {}

    def spy_transport(prompt, **kw):
        seen["prompt"] = prompt
        return stub_transport(prompt, **kw)

    filled = sf.fill_document("CVE-2099-1234", transport=spy_transport)
    assert "FAKE-ADVISORY-9Z" in seen["prompt"]
    assert "FAKE-PATCH-9Z" in seen["prompt"]
    assert "FETCHED EVIDENCE" in seen["prompt"]
    assert filled["fill"]["evidence"]["fetched"] is True
