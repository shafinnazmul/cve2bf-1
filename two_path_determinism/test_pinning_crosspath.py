#!/usr/bin/env python3
"""Tests for pinning (modal-then-medoid), the evidence-chain path, and
cross-path similarity.

Run:  python -m pytest test_pinning_crosspath.py -q
"""

import json

import pytest

import identicality as idn
import pinning


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def chain_entry(sink_cons, sha, mock=False, root_cause="Missing Code"):
    return {"chain": {"weaknesses": [
        {"step": 1, "class": "MMN", "cause": root_cause,
         "operation": "Deallocate", "consequence": "Dangling Pointer",
         "is_final": False},
        {"step": 2, "class": "MUS", "cause": "Dangling Pointer",
         "operation": "Write", "consequence": sink_cons, "is_final": True}],
        "failures": [{"class": "ACE"}]},
        "run": {"mock": mock, "chain_sha256": sha}}


def filled(cve, values, run_id):
    slots = [{"id": ax, "value": values.get(ax)} for ax in idn.FILL_AXES]
    return {"cve": cve, "document_type": "cve_candidate_slots_filled",
            "slots": slots, "fill": {"run_id": run_id}}


FV = {"C1": 2, "C2": "single-chain", "C3": "Code Bug", "C4": ["ACE"],
      "W1": ["Deallocate", "Write"], "W5": {"root": "Code Bug"},
      "W6": {"root": "Missing Code"}, "W8": ["Address Error", "x"],
      "W9": ["Dangling Pointer", "Use After Deallocate"], "W10": [], "W11": []}


# ---------------------------------------------------------------------------
# pinning: chains
# ---------------------------------------------------------------------------

def test_pin_chain_strict_mode():
    entries = [chain_entry("Use After Deallocate", s) for s in "abc"] + \
              [chain_entry("Object Corruption", "d")]
    sel = pinning.pin_chain(entries)
    assert sel["method"] == "mode"
    assert sel["modal_share"] == 0.75
    assert sel["chosen_run_id"] == "a"  # earliest run of the modal variant
    assert sel["pinned_chain"]["weaknesses"][-1]["consequence"] \
        == "Use After Deallocate"


def test_pin_chain_medoid_when_all_distinct():
    # three distinct sinks; the medoid is the one most similar to the others.
    entries = [chain_entry("Use After Deallocate", "a"),
               chain_entry("Object Corruption", "b"),
               chain_entry("Buffer Overflow", "c")]
    sel = pinning.pin_chain(entries)
    assert sel["method"] == "medoid"
    assert sel["n_variants"] == 3
    # all three differ only in the sink field, so S is equal pairwise and the
    # tie-break (smallest canonical, then run id) decides deterministically
    assert sel["chosen_run_id"] in {"a", "b", "c"}


def test_pin_chain_tie_for_mode_falls_to_medoid():
    entries = [chain_entry("Use After Deallocate", "a"),
               chain_entry("Use After Deallocate", "b"),
               chain_entry("Object Corruption", "c"),
               chain_entry("Object Corruption", "d")]
    sel = pinning.pin_chain(entries)
    assert sel["method"] == "medoid"  # 2 and 2, no strict mode


def test_pin_chain_excludes_mock():
    groups = [{"cve": "CVE-1", "matrix_key": "k", "chains": [
        chain_entry("Use After Deallocate", "a", mock=True),
        chain_entry("Object Corruption", "b", mock=False)]}]
    sel = pinning.pin_chain_group_file(groups)
    assert sel["k"] == 1  # only the real chain
    assert sel["pinned_chain"]["weaknesses"][-1]["consequence"] \
        == "Object Corruption"


def test_pin_chain_group_all_mock_returns_none():
    groups = [{"cve": "CVE-1", "matrix_key": "k", "chains": [
        chain_entry("Use After Deallocate", "a", mock=True)]}]
    assert pinning.pin_chain_group_file(groups) is None


def test_pin_is_deterministic():
    entries = [chain_entry("Use After Deallocate", "a"),
               chain_entry("Object Corruption", "b"),
               chain_entry("Buffer Overflow", "c")]
    a = pinning.pin_chain(list(entries))
    b = pinning.pin_chain(list(reversed(entries)))
    assert a["chosen_run_id"] == b["chosen_run_id"]  # order-independent


# ---------------------------------------------------------------------------
# pinning: fills
# ---------------------------------------------------------------------------

def test_pin_fill_mode():
    docs = [filled("CVE-1", FV, "r1"), filled("CVE-1", FV, "r2"),
            filled("CVE-1", dict(FV, C1=3), "r3")]
    sel = pinning.pin_fill(docs)
    assert sel["method"] == "mode" and sel["modal_share"] == 0.6667
    assert sel["chosen_run_id"] == "r1"
    assert sel["kind"] == "fill" and sel["cve"] == "CVE-1"


def test_pin_fill_medoid_all_distinct():
    docs = [filled("CVE-1", FV, "r1"),
            filled("CVE-1", dict(FV, C1=3), "r2"),
            filled("CVE-1", dict(FV, C3="Specification Bug"), "r3")]
    sel = pinning.pin_fill(docs)
    assert sel["method"] == "medoid"


# ---------------------------------------------------------------------------
# cross-path similarity
# ---------------------------------------------------------------------------

def test_cross_path_identical():
    c = chain_entry("Use After Deallocate", "a")["chain"]
    r = idn.cross_path_similarity(c, json.loads(json.dumps(c)))
    assert r["exact_match"] is True
    assert r["structural_similarity_S"] == 1.0
    assert all(r["per_axis_agreement"].values())


def test_cross_path_one_field_diff():
    cs = chain_entry("Use After Deallocate", "a")["chain"]
    ce = chain_entry("Object Corruption", "b")["chain"]
    r = idn.cross_path_similarity(cs, ce)
    assert r["exact_match"] is False
    assert r["structural_similarity_S"] > 0.8
    assert r["per_axis_agreement"]["root_cause"] is True
    assert r["per_axis_agreement"]["sink_consequence"] is False


def test_cross_path_batch_aggregates():
    cs = chain_entry("Use After Deallocate", "a")["chain"]
    ce = chain_entry("Object Corruption", "b")["chain"]
    same = chain_entry("Use After Deallocate", "c")["chain"]
    pairs = [
        {"cve": "CVE-1", "chain_slots": cs, "chain_evidence": ce},
        {"cve": "CVE-2", "chain_slots": same,
         "chain_evidence": json.loads(json.dumps(same))},
    ]
    res = idn.cross_path_batch(pairs)
    s = res["summary"]
    assert s["n_cves"] == 2
    assert s["exact_match_rate"] == 0.5
    assert s["per_axis_agreement_rate"]["root_cause"] == 1.0
    assert s["per_axis_agreement_rate"]["sink_consequence"] == 0.5


def test_cross_path_batch_empty():
    res = idn.cross_path_batch([])
    assert res["summary"]["n_cves"] == 0


# ---------------------------------------------------------------------------
# evidence-chain module (offline)
# ---------------------------------------------------------------------------

def test_evidence_chain_mock_and_store(tmp_path, monkeypatch):
    import config
    import evidence_chain as ec
    monkeypatch.setattr(config, "EVIDENCE_CHAINS_OUTPUT_DIR",
                        str(tmp_path / "ev"), raising=False)
    cve = "CVE-2099-0001"
    # supply metadata so no corpus fetch is needed
    entry = ec.generate_evidence_chain(
        cve, metadata={"description": "x", "references": []}, mock=True)
    assert entry["run"]["path"] == "evidence" and entry["run"]["mock"] is True
    # store two rounds directly; they share one evidence group
    ec.append_evidence_chain(cve, entry)
    p2, n = ec.append_evidence_chain(cve, entry)
    assert n == 2
    data = json.loads(p2.read_text())
    assert len(data) == 1 and data[0]["path"] == "evidence"
    assert len(data[0]["chains"]) == 2
