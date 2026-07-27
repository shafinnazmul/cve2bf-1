#!/usr/bin/env python3
"""Tests for metric scoping: score only the first N CVEs and the first R
stored rounds, independent of how much exists on disk.

Run:  python -m pytest test_metric_scope.py -q
"""

import json

import identicality as idn


def _chain_entry(sha, mock=False, cls="DVL"):
    return {"chain": {"weaknesses": [{"step": 1, "class": cls,
            "cause": "Missing Code", "operation": "Validate",
            "consequence": "Invalid Data", "is_final": True}],
            "failures": [{"class": "IEX"}]},
            "run": {"mock": mock, "chain_sha256": sha}}


def _filled(cve, run_id, c1):
    return {"document_type": "cve_candidate_slots_filled", "cve": cve,
            "fill": {"run_id": run_id},
            "slots": [{"id": "C1", "value": c1}, {"id": "C2", "value": "s"}]}


def test_batch_metrics_max_rounds(tmp_path):
    # five stored chains; the first two agree, the later three diverge
    entries = [_chain_entry("a"), _chain_entry("a"),
               _chain_entry("b", cls="MUS"), _chain_entry("c", cls="MAD"),
               _chain_entry("d", cls="TCM")]
    data = [{"cve": "CVE-2099-0001", "matrix_key": "k", "slot-matrix": {},
             "chains": entries}]
    (tmp_path / "cve-2099-0001-chains.json").write_text(json.dumps(data))

    full = idn.batch_metrics(tmp_path)
    assert full["groups"][0]["k_chains"] == 5

    capped = idn.batch_metrics(tmp_path, max_rounds=2)
    g = capped["groups"][0]
    assert g["k_chains"] == 2
    assert g["exact_determinism_D"] == 1.0  # only the two agreeing rounds
    assert capped["max_rounds"] == 2


def test_batch_metrics_max_rounds_is_prefix(tmp_path):
    # capping keeps the EARLIEST rounds (append order), not a sample
    entries = [_chain_entry("x", cls="MUS"), _chain_entry("y", cls="MAD"),
               _chain_entry("z", cls="MAD")]
    data = [{"cve": "CVE-2099-0002", "matrix_key": "k", "slot-matrix": {},
             "chains": entries}]
    (tmp_path / "cve-2099-0002-chains.json").write_text(json.dumps(data))
    capped = idn.batch_metrics(tmp_path, max_rounds=2)
    g = capped["groups"][0]
    assert g["k_chains"] == 2 and g["exact_determinism_D"] == 0.0


def test_fill_groups_max_runs(tmp_path):
    # four runs for one CVE; names sort chronologically
    for i, c1 in enumerate([1, 1, 2, 3], 1):
        doc = _filled("CVE-2099-0003", f"r{i}", c1)
        (tmp_path / f"filled_CVE-2099-0003_2026070{i}T000000Z_0000000{i}.json"
         ).write_text(json.dumps(doc))
    groups = idn.load_fill_groups(tmp_path, max_runs=2)
    assert len(groups["CVE-2099-0003"]) == 2
    res = idn.fill_batch_metrics(tmp_path, max_runs=2)
    row = res["groups"][0]
    assert row["k_fills"] == 2
    assert row["whole_matrix_agreement_F"] == 1.0  # first two runs agree
    assert res["max_runs"] == 2


def test_fill_groups_cve_filter(tmp_path):
    for cve in ("CVE-2099-0004", "CVE-2099-0005"):
        for i in range(1, 3):
            doc = _filled(cve, f"r{i}", 1)
            (tmp_path /
             f"filled_{cve}_2026070{i}T000000Z_0000000{i}.json"
             ).write_text(json.dumps(doc))
    res = idn.fill_batch_metrics(tmp_path, cves=["CVE-2099-0004"])
    assert res["n_cves_with_fills"] == 1
    assert res["groups"][0]["cve"] == "CVE-2099-0004"
