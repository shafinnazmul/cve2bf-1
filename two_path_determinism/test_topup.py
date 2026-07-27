#!/usr/bin/env python3
"""Tests for top-up: the count-existing-and-generate-only-the-shortfall
feature shared by the multi-round generating commands.

Run:  python -m pytest test_topup.py -q
"""

import json

import pytest

import cli_common
import chain_generation as cg
import evidence_chain as ec


# ---------------------------------------------------------------------------
# the shortfall arithmetic
# ---------------------------------------------------------------------------

def test_topup_todo():
    assert cli_common.topup_todo(0, 5) == 5
    assert cli_common.topup_todo(3, 5) == 2
    assert cli_common.topup_todo(5, 5) == 0
    assert cli_common.topup_todo(7, 5) == 0   # already over target, never negative


def test_print_plan_totals(capsys):
    rows = [("a", 3, 2), ("b", 5, 0), ("c", 2, 3)]
    total = cli_common.print_plan(rows, "CVE", 5)
    assert total == 5
    out = capsys.readouterr().out
    assert "2 below target" in out and "5 rounds to do" in out
    assert "a: 3/5" in out and "b: 5/5" in out and "complete" in out


# ---------------------------------------------------------------------------
# counting existing outputs: slots-based chains, by slot-matrix group
# ---------------------------------------------------------------------------

def _doc(cve, c1=2):
    # a filled document whose slot-matrix is stable for a given c1
    return {"document_type": "cve_candidate_slots_filled", "cve": cve,
            "content_sha256": "x",
            "slots": [{"id": "C1", "value": c1}, {"id": "C2", "value": "s"}]}


def _chain_entry(sha, mock=False):
    return {"chain": {"weaknesses": [{"step": 1, "class": "DVL",
            "cause": "Missing Code", "operation": "Validate",
            "consequence": "Invalid Data", "is_final": True}],
            "failures": [{"class": "IEX"}]},
            "run": {"mock": mock, "chain_sha256": sha}}


def test_count_chains_for_doc(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "CHAINS_OUTPUT_DIR", str(tmp_path),
                        raising=False)
    doc = _doc("CVE-2099-0001")
    key = cg.matrix_key(doc["cve"], cg.slot_matrix(doc))
    data = [{"cve": "CVE-2099-0001", "matrix_key": key, "slot-matrix": {},
             "chains": [_chain_entry("a"), _chain_entry("b"),
                        _chain_entry("m", mock=True)]}]
    cg.chains_path("CVE-2099-0001").write_text(json.dumps(data))
    # include mock (top-up counts all stored outputs)
    assert cg.count_chains_for_doc(doc, include_mock=True) == 3
    # real only (determinism-style)
    assert cg.count_chains_for_doc(doc, include_mock=False) == 2
    # a different matrix has nothing yet
    assert cg.count_chains_for_doc(_doc("CVE-2099-0001", c1=9),
                                   include_mock=True) == 0


def test_count_chains_topup_shortfall(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "CHAINS_OUTPUT_DIR", str(tmp_path),
                        raising=False)
    doc = _doc("CVE-2099-0002")
    key = cg.matrix_key(doc["cve"], cg.slot_matrix(doc))
    data = [{"cve": "CVE-2099-0002", "matrix_key": key, "slot-matrix": {},
             "chains": [_chain_entry("a"), _chain_entry("b")]}]
    cg.chains_path("CVE-2099-0002").write_text(json.dumps(data))
    existing = cg.count_chains_for_doc(doc, include_mock=True)
    assert cli_common.topup_todo(existing, 5) == 3


# ---------------------------------------------------------------------------
# counting existing outputs: evidence-based chains, per CVE
# ---------------------------------------------------------------------------

def test_count_evidence_chains(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "EVIDENCE_CHAINS_OUTPUT_DIR", str(tmp_path),
                        raising=False)
    cve = "CVE-2099-0003"
    assert ec.count_chains(cve, include_mock=True) == 0   # nothing yet
    data = [{"cve": cve, "matrix_key": "k", "path": "evidence",
             "slot-matrix": {}, "chains": [_chain_entry("a"),
                                           _chain_entry("m", mock=True)]}]
    ec.chains_path(cve).write_text(json.dumps(data))
    assert ec.count_chains(cve, include_mock=True) == 2
    assert ec.count_chains(cve, include_mock=False) == 1
    assert cli_common.topup_todo(
        ec.count_chains(cve, include_mock=True), 4) == 2


# ---------------------------------------------------------------------------
# the top-up loop converges and is idempotent (simulated)
# ---------------------------------------------------------------------------

def test_topup_loop_converges(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "EVIDENCE_CHAINS_OUTPUT_DIR", str(tmp_path),
                        raising=False)
    cve = "CVE-2099-0004"
    target = 5

    def run_topup_once():
        todo = cli_common.topup_todo(
            ec.count_chains(cve, include_mock=True), target)
        for i in range(todo):
            ec.append_evidence_chain(cve, _chain_entry(f"r{i}"))
        return todo

    # first pass: two rounds already there, then top-up to 5
    ec.append_evidence_chain(cve, _chain_entry("pre1"))
    ec.append_evidence_chain(cve, _chain_entry("pre2"))
    did = run_topup_once()
    assert did == 3
    assert ec.count_chains(cve, include_mock=True) == 5
    # second pass is a no-op
    assert run_topup_once() == 0
    assert ec.count_chains(cve, include_mock=True) == 5
