#!/usr/bin/env python3
"""Tests for reconciliation: rebuild the tracking indexes from the files on
disk, purge files that fail their prerequisites, never invent data.

Run:  python -m pytest test_reconcile.py -q
"""

import json

import pytest

import config
import reconcile as rc
import slot_generation as sg


DRAW_CVE = None  # resolved from the shipped draw list in a fixture


@pytest.fixture()
def slots_env(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SLOTS_OUTPUT_DIR", str(tmp_path),
                        raising=False)
    draw = sg.load_draw_list()
    cve_a = sg.normalize_cve_id(draw[0]["cve_id"])
    cve_b = sg.normalize_cve_id(draw[1]["cve_id"])
    return tmp_path, cve_a, cve_b


def _slot_doc(cve):
    return {"document_type": "cve_candidate_slots_instantiation",
            "cve": cve, "generated_at": "2026-07-01T00:00:00+00:00",
            "content_sha256": "s", "stratum": {"stratum": "S1"},
            "metadata": {"primary_cwe": "CWE-125"}, "slots": []}


def _write_slot(d, cve, doc=None):
    p = d / f"candidate_slots_{cve}.json"
    p.write_text(json.dumps(doc or _slot_doc(cve)))
    return p


def test_rebuild_index_from_files(slots_env):
    d, cve_a, cve_b = slots_env
    _write_slot(d, cve_a)
    _write_slot(d, cve_b)
    # stale index: knows only cve_a plus a ghost whose file never existed
    (d / "_index.json").write_text(json.dumps(
        {"generated": {cve_a: {"file": f"candidate_slots_{cve_a}.json"},
                       "CVE-2099-9999": {"file": "candidate_slots_CVE-2099-9999.json"}}}))
    rep = rc.reconcile_slots(apply=True)
    assert sorted(rep["index_added"]) == [cve_b]
    assert rep["index_removed"] == ["CVE-2099-9999"]
    idx = sg.load_index()["generated"]
    assert set(idx) == {cve_a, cve_b}


def test_deleted_file_leaves_index_then_reconcile_heals(slots_env):
    d, cve_a, cve_b = slots_env
    pa = _write_slot(d, cve_a)
    _write_slot(d, cve_b)
    rc.reconcile_slots(apply=True)
    pa.unlink()  # simulate the user deleting a slot file
    rep = rc.reconcile_slots(apply=True)
    assert rep["index_removed"] == [cve_a]
    idx = sg.load_index()["generated"]
    assert set(idx) == {cve_b}
    # cve_a is now eligible for regeneration by the generation steps


def test_unknown_cve_slot_is_purged_not_indexed(slots_env):
    d, cve_a, _ = slots_env
    _write_slot(d, cve_a)
    # a slot for a CVE outside the draw list fails its prerequisites
    ghost = "CVE-2098-1234"
    _write_slot(d, ghost)
    rep = rc.reconcile_slots(apply=True, purge=True)
    assert rep["files_invalid"] == 1
    assert rep["invalid"][0]["file"] == f"candidate_slots_{ghost}.json"
    assert "draw list" in rep["invalid"][0]["problems"][0]
    assert rep["invalid"][0]["action"].startswith("quarantined")
    assert not (d / f"candidate_slots_{ghost}.json").exists()
    assert (d / rc.QUARANTINE_DIRNAME / f"candidate_slots_{ghost}.json").exists()
    idx = sg.load_index()["generated"]
    assert ghost not in idx and cve_a in idx


def test_identity_mismatch_flagged(slots_env):
    d, cve_a, cve_b = slots_env
    # document says cve_b but the file is named for cve_a
    _write_slot(d, cve_a, doc=_slot_doc(cve_b))
    rep = rc.reconcile_slots(apply=False)
    assert rep["files_invalid"] == 1
    assert any("identity mismatch" in p
               for p in rep["invalid"][0]["problems"])


def test_check_mode_changes_nothing(slots_env):
    d, cve_a, _ = slots_env
    _write_slot(d, cve_a)
    ghost = "CVE-2098-4321"
    _write_slot(d, ghost)
    rep = rc.reconcile_slots(apply=False, purge=True)
    assert rep["applied"] is False
    # nothing moved, nothing written
    assert (d / f"candidate_slots_{ghost}.json").exists()
    assert not (d / "_index.json").exists()


def test_reconcile_never_creates_documents(slots_env):
    d, cve_a, _ = slots_env
    rep = rc.reconcile_slots(apply=True)
    assert rep["files_valid"] == 0
    # an empty store reconciles to an empty index; no file appears
    assert list(d.glob("candidate_slots_*.json")) == []
