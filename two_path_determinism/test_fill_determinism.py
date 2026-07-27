#!/usr/bin/env python3
"""Tests for the fill-determinism metrics, the /fill/identicality endpoint,
the RUN_MODE interface setting, and the glossary route.

Run:  python -m pytest test_fill_determinism.py -q
"""

import json
from pathlib import Path

import pytest

import config
import identicality as idn


def _filled(cve, values):
    """A minimal filled document carrying the given {slot: value} answers."""
    slots = [{"id": ax, "value": values.get(ax, "sTODO_UNMAPPED")}
             for ax in idn.FILL_AXES]
    # extra non-scored slots, as real documents have
    slots.append({"id": "W2", "value": "sTODO_DERIVED-PENDING-FREE-SLOTS"})
    return {"document_type": "cve_candidate_slots_filled", "cve": cve,
            "slots": slots, "metadata": {}}


BASE = {"C1": 2, "C2": "single-chain", "C3": "Code Bug", "C4": ["IEX"],
        "W1": ["Validate", "Read"], "W5": {"root": "Code Bug"},
        "W6": {"root": "Missing Code"},
        "W8": ["Data Error", "Memory Corruption/Disclosure Final Error"],
        "W9": ["Invalid Data", "Buffer Over-Read"], "W10": [], "W11": []}


def test_fill_group_metrics_identical_and_divergent():
    a, b = _filled("CVE-2099-1", BASE), _filled("CVE-2099-1", BASE)
    m = idn.fill_group_metrics([a, b])
    assert m["whole_matrix_agreement_F"] == 1.0
    assert all(v == 1.0 for v in m["per_slot_agreement"].values())
    assert all(p["n_variants"] == 1 and p["normalized_entropy"] == 0.0
               for p in m["per_slot_variants"].values())

    other = dict(BASE, W6={"root": "Erroneous Code"}, C1=3)
    m2 = idn.fill_group_metrics([a, _filled("CVE-2099-1", other)])
    assert m2["whole_matrix_agreement_F"] == 0.0
    assert m2["per_slot_agreement"]["W6"] == 0.0
    assert m2["per_slot_agreement"]["C2"] == 1.0
    assert m2["per_slot_variants"]["W6"]["n_variants"] == 2


def test_fill_group_metrics_needs_two():
    assert idn.fill_group_metrics([_filled("CVE-2099-1", BASE)]) is None


def test_fleiss_kappa_perfect_agreement_is_na_when_pooled_uniform():
    groups = {"CVE-2099-1": [_filled("CVE-2099-1", BASE)] * 2,
              "CVE-2099-2": [_filled("CVE-2099-2", BASE)] * 2}
    k = idn.fleiss_kappa_per_slot(groups)
    # every rating identical: pe = 1, kappa undefined by convention
    assert k["C2"]["kappa"] is None and k["C2"]["po"] == 1.0


def test_fleiss_kappa_detects_stability_difference():
    v1 = dict(BASE, C3="Code Bug")
    v2 = dict(BASE, C3="Specification Bug")
    groups = {
        # within-CVE agreement on C3 in one CVE, disagreement in the other
        "CVE-2099-1": [_filled("CVE-2099-1", v1), _filled("CVE-2099-1", v1)],
        "CVE-2099-2": [_filled("CVE-2099-2", v1), _filled("CVE-2099-2", v2)],
    }
    k = idn.fleiss_kappa_per_slot(groups)
    assert k["C3"]["po"] == 0.5
    assert k["C3"]["kappa"] is not None
    assert k["C3"]["band"] in {"poor", "slight", "fair", "moderate",
                               "substantial", "almost perfect"}


def test_kappa_band_edges():
    assert idn.kappa_band(None) is None
    assert idn.kappa_band(-0.1) == "poor"
    assert idn.kappa_band(0.10) == "slight"
    assert idn.kappa_band(0.30) == "fair"
    assert idn.kappa_band(0.50) == "moderate"
    assert idn.kappa_band(0.70) == "substantial"
    assert idn.kappa_band(0.95) == "almost perfect"


def test_fill_batch_metrics_and_outputs(tmp_path):
    fills = tmp_path / "slots_filled"
    fills.mkdir()
    docs = [("CVE-2099-1", BASE), ("CVE-2099-1", dict(BASE, C1=3)),
            ("CVE-2099-2", BASE), ("CVE-2099-2", BASE)]
    for i, (cve, vals) in enumerate(docs):
        (fills / f"filled_{cve}_2026010{i}T000000Z_{i:08d}.json").write_text(
            json.dumps(_filled(cve, vals)), encoding="utf-8")
    res = idn.fill_batch_metrics(fills)
    assert res["n_cves_scored"] == 2
    s = res["summary"]
    assert s["whole_matrix_agreement_F_mean"] == 0.5
    assert s["per_slot_agreement_mean"]["C1"] == 0.5
    assert s["per_slot_agreement_mean"]["C2"] == 1.0
    rank = s["slot_stability_ranking_most_stable_first"]
    assert rank.index("C2") < rank.index("C1")
    out_j, out_c = tmp_path / "r.json", tmp_path / "r.csv"
    idn.write_fill_outputs(res, out_json=out_j, out_csv=out_c)
    assert out_j.exists() and "cve," in out_c.read_text()


def test_chain_impact_association(tmp_path, monkeypatch):
    """Two fills with different matrices whose chains differ: the slot that
    disagrees gets a defined P(diff|slot diff); a slot that always agrees
    gets a defined P(diff|slot agree); impact is their difference where both
    exist."""
    import chain_generation as cg
    fills = tmp_path / "slots_filled"; fills.mkdir()
    chains = tmp_path / "chains_out"; chains.mkdir()
    a = _filled("CVE-2099-1", BASE)
    b = _filled("CVE-2099-1", dict(BASE, W6={"root": "Erroneous Code"}))
    (fills / "filled_CVE-2099-1_20260101T000000Z_aaaaaaaa.json").write_text(
        json.dumps(a), encoding="utf-8")
    (fills / "filled_CVE-2099-1_20260102T000000Z_bbbbbbbb.json").write_text(
        json.dumps(b), encoding="utf-8")
    key_a = cg.matrix_key("CVE-2099-1", cg.slot_matrix(a))
    key_b = cg.matrix_key("CVE-2099-1", cg.slot_matrix(b))
    chain_a = {"weaknesses": [{"step": 1, "class": "DVL", "cause": "Missing Code",
                               "operation": "Validate",
                               "consequence": "Invalid Data",
                               "is_final": True}],
               "failures": [{"class": "IEX"}]}
    chain_b = json.loads(json.dumps(chain_a))
    chain_b["weaknesses"][0]["cause"] = "Erroneous Code"
    data = [
        {"cve": "CVE-2099-1", "matrix_key": key_a, "slot-matrix": {},
         "chains": [{"chain": chain_a, "run": {"mock": False}}]},
        {"cve": "CVE-2099-1", "matrix_key": key_b, "slot-matrix": {},
         "chains": [{"chain": chain_b, "run": {"mock": False}}]},
    ]
    (chains / "cve-2099-1-chains.json").write_text(json.dumps(data),
                                                   encoding="utf-8")
    groups = idn.load_fill_groups(fills)
    ci = idn.chain_impact(groups, chains)
    assert ci["n_pairs_scored"] == 1
    w6 = ci["per_slot"]["W6"]
    assert w6["n_slot_diff_pairs"] == 1 and \
        w6["p_chain_diff_given_slot_diff"] == 1.0
    c2 = ci["per_slot"]["C2"]
    assert c2["n_slot_agree_pairs"] == 1 and \
        c2["p_chain_diff_given_slot_agree"] == 1.0
    # W6 never agreed and C2 never differed, so each has one one-sided rate
    assert w6["impact_risk_difference"] is None
    assert c2["impact_risk_difference"] is None


def test_fill_identicality_endpoint(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import fill_api
    fills = tmp_path / "slots_filled"; fills.mkdir()
    for i, vals in enumerate([BASE, dict(BASE, C1=3)]):
        (fills / f"filled_CVE-2099-1_2026010{i}T000000Z_{i:08d}.json"
         ).write_text(json.dumps(_filled("CVE-2099-1", vals)),
                      encoding="utf-8")
    monkeypatch.setattr(config, "FILL_OUTPUT_DIR", str(fills), raising=False)
    monkeypatch.setattr(config, "CHAINS_OUTPUT_DIR",
                        str(tmp_path / "none"), raising=False)
    app = FastAPI(); app.include_router(fill_api.router)
    c = TestClient(app)
    r = c.get("/fill/identicality")
    j = r.json()
    assert r.status_code == 200 and j["n_cves_scored"] == 1
    assert j["groups"][0]["per_slot_agreement"]["C1"] == 0.0
    assert "chain_impact" not in j  # chains dir absent


def test_run_mode_injection(monkeypatch):
    from fastapi.testclient import TestClient
    import app as app_mod
    c = TestClient(app_mod.app)
    monkeypatch.setattr(config, "RUN_MODE", "USER", raising=False)
    for path in ["/slots/ui", "/fill/ui", "/chains/ui"]:
        r = c.get(path)
        assert "const RUN_MODE='USER'" in r.text, path
        assert "__CVE2BF_RUNMODE__" not in r.text, path
    monkeypatch.setattr(config, "RUN_MODE", "ADMIN", raising=False)
    r = c.get("/fill/ui")
    assert "const RUN_MODE='ADMIN'" in r.text


def test_glossary_route():
    from fastapi.testclient import TestClient
    import app as app_mod
    c = TestClient(app_mod.app)
    r = c.get("/glossary")
    assert r.status_code == 200
    assert "Glossary" in r.text and 'class="cve2bf-nav"' in r.text
    for needle in ("matrix_key", "Wilson", "Fleiss", "sTODO_"):
        assert needle in r.text, needle
    r = c.get("/glossary/download")
    assert r.status_code == 200
    assert "GLOSSARY.md" in r.headers.get("content-disposition", "")
