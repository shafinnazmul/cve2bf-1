#!/usr/bin/env python3
"""Tests for the empirical step-wise derivation engine and its router.

The oracle is monkeypatched with a scripted answer sheet that reproduces
the decision sequence of the CVE-2022-34835 empirical procedure for the
sink layer and the root layer, so the tests exercise: the plan cursor,
the deterministic class pinning from a final error, the dynamic insertion
of operand-value steps, the fault-to-consequence promotion, the crossing
note, the stopping test on a bug, and the canonical chain projection.
No network and no model are involved.
"""
import json

import pytest
from fastapi.testclient import TestClient

import bf_vocab as V
import empirical_steps as E


# ---------------------------------------------------------------------------
# scripted oracle: answers keyed by a substring of the question
# ---------------------------------------------------------------------------
def scripted_oracle(script, line_start=10):
    """A fake oracle that also returns an advancing stopping point (W6).

    Each answer reports a later line than the previous one, which is what a
    model that keeps reading forward would do, so the tests can assert that
    the engine records the cursor and never rewinds it.
    """
    calls = []
    state = {"line": line_start}

    def fake_ask(question, menu, evidence, *, multi=False, context="",
                 progress="", request_id=""):
        calls.append({"question": question, "progress": progress})
        state["line"] += 5
        sp = {"evidence_key": "patch_diff", "last_line": state["line"],
              "anchor": f"line {state['line']}"}
        for key, value in script:
            if key in question:
                if multi:
                    vals = value if isinstance(value, list) else [value]
                    assert all(v in menu for v in vals), (question, vals, menu)
                    return {"value": vals, "justification": f"scripted: {key}",
                            "stopping_point": sp}
                assert value in menu, (question, value, menu)
                return {"value": value, "justification": f"scripted: {key}",
                        "stopping_point": sp}
        raise AssertionError(f"no scripted answer for: {question}")

    fake_ask.calls = calls
    return fake_ask


SINK_THEN_ROOT = [
    ("failure classes", ["ACE", "DOS"]),
    ("final error", "Buffer Overflow"),
    # S1 (MUS is pinned deterministically from the final error)
    ("Which MUS operation", "Write"),
    ('operation "Write" to misbehave', "Overbound Pointer"),
    ('"Mechanism" value applies to the operation "Write"', "Sequential"),
    ('"Source Code" value applies to the operation "Write"', "Codebase"),
    ('"Execution Space" value applies to the operation "Write"',
     "Bare-Metal"),
    ("load-bearing", ["Address State", "Size Kind"]),
    ('"Address State" value', "Stack"),
    ('"Size Kind" value', "Used"),
    # S2: class for the promoted fault, then a bug to stop the walk
    ('produces the error "Overbound Pointer"', "MAD"),
    ("Which MAD operation", "Reposition"),
    ('operation "Reposition" to misbehave', "Erroneous Code"),
    ('"Mechanism" value applies to the operation "Reposition"',
     "Sequential"),
    ('"Source Code" value applies to the operation "Reposition"',
     "Codebase"),
    ('"Execution Space" value applies to the operation "Reposition"',
     "Bare-Metal"),
]


def run_all(session):
    guard = 0
    while not session.done and session.error is None:
        session.execute_next()
        guard += 1
        assert guard < 80, "runaway plan"


@pytest.fixture()
def evidence():
    return {"description": "stack buffer overflow in the i2c md command",
            "advisory_text": "A stack buffer overflow can crash the device "
                             "or allow code execution.",
            "source_file": "data[i++] = readb(&i2c->iicds);"}


def test_engine_walks_sink_then_stops_on_bug(monkeypatch, evidence):
    monkeypatch.setattr(E, "_ask_oracle", scripted_oracle(SINK_THEN_ROOT))
    s = E.create_session("CVE-2022-34835")
    s.evidence = evidence
    run_all(s)

    assert s.done and s.error is None
    assert s.failure == ["ACE", "DOS"]
    assert [l["class"] for l in s.layers] == ["MUS", "MAD"]

    # deterministic class pinning at S1 from the final-error category
    class_steps = [a for a in s.audit if a["label"] == "CLASS-LOOKUP"]
    assert class_steps[0]["mode"] == "deterministic"
    assert class_steps[0]["result"] == "MUS"

    # fault promotion: S1 cause equals S2 consequence, recorded as a
    # deterministic CONSEQUENCE-LOOKUP
    promo = [a for a in s.audit
             if a["label"] == "CONSEQUENCE-LOOKUP" and a["layer"] == 2]
    assert promo and promo[0]["mode"] == "deterministic"
    assert promo[0]["result"] == "Overbound Pointer"
    assert s.layers[1]["consequence"] == s.layers[0]["cause"]

    # stopping test: bug at S2 ends the chain with no S3
    stops = [a for a in s.audit if a["label"] == "STOPPING-TEST"]
    assert "FAULT" in stops[0]["result"] and "BUG" in stops[1]["result"]
    assert len(s.layers) == 2

    # dynamic operand-value steps were inserted for exactly the two facets
    facet_steps = [a for a in s.audit
                   if a["label"].startswith("OPN-ATTR-VAL-LOOKUP:")]
    assert {a["label"].split(":", 1)[1] for a in facet_steps
            if a["layer"] == 1} == {"Address State", "Size Kind"}
    assert s.layers[0]["operand_attributes"] == {"Address State": "Stack",
                                                 "Size Kind": "Used"}


def test_chain_projection_is_root_first(monkeypatch, evidence):
    monkeypatch.setattr(E, "_ask_oracle", scripted_oracle(SINK_THEN_ROOT))
    s = E.create_session("CVE-2022-34835")
    s.evidence = evidence
    run_all(s)
    chain = s.chain()
    assert chain["complete"] is True
    assert [w["class"] for w in chain["weaknesses"]] == ["MAD", "MUS"]
    assert chain["weaknesses"][0]["cause"] == "Erroneous Code"
    assert chain["weaknesses"][-1]["consequence"] == "Buffer Overflow"
    # every emitted value is inside the closed sets
    for w in chain["weaknesses"]:
        assert w["class"] in V.WEAKNESS_CLASSES
        assert w["operation"] in V.OPERATIONS_BY_CLASS[w["class"]]
        assert w["cause"] in V.ALL_CAUSE_VALUES
        assert w["consequence"] in V.ALL_CONSEQUENCE_VALUES


def test_menu_guard_rejects_out_of_menu_values():
    with pytest.raises(ValueError):
        E.create_session("not-a-cve")


def test_router_end_to_end(monkeypatch, evidence):
    import app as app_module
    import empirical_api
    monkeypatch.setattr(E, "_ask_oracle", scripted_oracle(SINK_THEN_ROOT))
    monkeypatch.setattr(empirical_api.evidence_mod, "get_bundle",
                        lambda cve, **kw: (dict(evidence), False))
    client = TestClient(app_module.app)

    r = client.post("/empirical/session", json={"cve": "cve-2022-34835"})
    assert r.status_code == 200
    sid = r.json()["session_id"]

    # a step before evidence collection is a 409, not a crash
    r = client.post(f"/empirical/session/{sid}/step")
    assert r.status_code == 409

    r = client.post(f"/empirical/session/{sid}/evidence")
    assert r.status_code == 200
    summary = r.json()["evidence_summary"]
    assert summary["advisory_text"] is True
    assert summary["source_file"] == 1

    done = False
    for _ in range(80):
        r = client.post(f"/empirical/session/{sid}/step")
        assert r.status_code == 200, r.text
        if r.json()["done"]:
            done = True
            break
    assert done

    r = client.get(f"/empirical/session/{sid}/chain")
    assert r.status_code == 200
    body = r.json()
    assert body["chain"]["complete"] is True
    assert "verification" in body

    # UI page renders with the nav entry
    r = client.get("/empirical/ui")
    assert r.status_code == 200
    assert "Empirical Walkthrough" in r.text


# ---------------------------------------------------------------------------
# W6: evidence cursor, shared derivation progress, no duplicate re-derivation
# ---------------------------------------------------------------------------
def test_progress_is_shared_with_the_oracle(monkeypatch, evidence):
    """The model must be told what is already derived and already read.

    The duplicate-weakness defect was caused by the engine re-sending the same
    bundle with no derivation progress, so the model re-read the same code and
    re-derived the same weakness. Every call past the sink must therefore
    carry both facts.
    """
    fake = scripted_oracle(SINK_THEN_ROOT)
    monkeypatch.setattr(E, "_ask_oracle", fake)
    s = E.create_session("CVE-2022-34835")
    s.evidence = evidence
    run_all(s)

    later = [c for c in fake.calls if c["progress"]]
    assert later, "no call carried a progress block"
    joined = " ".join(c["progress"] for c in later)
    assert "Already derived" in joined
    assert "Evidence already accounted for" in joined
    assert "patch_diff up to line" in joined

    # the S2 class question must name the S1 weakness it sits behind
    s2 = [c for c in fake.calls
          if "weakness class produces" in c["question"]]
    assert s2 and "MUS" in s2[0]["progress"]


def test_cursor_advances_and_never_rewinds(monkeypatch, evidence):
    monkeypatch.setattr(E, "_ask_oracle", scripted_oracle(SINK_THEN_ROOT))
    s = E.create_session("CVE-2022-34835")
    s.evidence = evidence
    run_all(s)

    assert "patch_diff" in s.evidence_cursor
    lines = [h["last_line"] for h in s.cursor_history
             if h["evidence_key"] == "patch_diff"]
    assert lines == sorted(lines), "cursor history went backwards"
    assert s.evidence_cursor["patch_diff"]["last_line"] == max(lines)

    # every llm step carries its cursor into the audit trail
    llm_steps = [a for a in s.audit if a["mode"] == "llm"]
    assert llm_steps and all("stopping_point" in a for a in llm_steps)
    # deterministic steps carry none: no model read, so no cursor to report
    det = [a for a in s.audit if a["mode"] == "deterministic"]
    assert det and all("stopping_point" not in a for a in det)


def test_cursor_high_water_mark_ignores_a_backward_report(monkeypatch,
                                                          evidence):
    """A step that reads behind the derivation must not rewind the cursor."""
    s = E.create_session("CVE-2022-34835")
    s.evidence = evidence
    s._advance_cursor("OPERATION-LOOKUP", 1,
                      {"evidence_key": "patch_diff", "last_line": 90,
                       "anchor": "a"})
    s._advance_cursor("CAUSE-LOOKUP", 1,
                      {"evidence_key": "patch_diff", "last_line": 40,
                       "anchor": "b"})
    assert s.evidence_cursor["patch_diff"]["last_line"] == 90
    assert len(s.cursor_history) == 2, "history must keep both reports"


def test_malformed_stopping_point_degrades_and_does_not_crash():
    for raw in (None, "nonsense", {}, {"evidence_key": "made_up",
                                       "last_line": "x", "anchor": 5}):
        sp = E._normalize_stopping_point(raw)
        assert sp["evidence_key"] in tuple(E.CODE_EVIDENCE_KEYS) + ("none",)
        assert isinstance(sp["last_line"], int) and sp["last_line"] >= 0
        assert isinstance(sp["anchor"], str)


def test_schema_requires_a_stopping_point():
    sch = E._menu_schema(["a", "b"])
    assert "stopping_point" in sch["required"]
    props = sch["properties"]["stopping_point"]["properties"]
    assert set(props) == {"evidence_key", "last_line", "anchor"}
    assert "none" in props["evidence_key"]["enum"]
