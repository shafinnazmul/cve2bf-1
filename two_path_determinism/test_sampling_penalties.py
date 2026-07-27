#!/usr/bin/env python3
"""Tests for the anti-repetition sampling penalties passed through to vLLM.

Run:  python -m pytest test_sampling_penalties.py -q
"""

import llm_client as L


def _capture(monkeypatch):
    seen = {}

    def fake_post(url, payload, timeout):
        seen.clear()
        seen.update(payload)
        return {"choices": [{"text":
                '{"cve":"CVE-1","weaknesses":[{"step":1,"class":"DVL",'
                '"cause":"Missing Code","operation":"Validate",'
                '"consequence":"Invalid Data","is_final":true}],'
                '"failures":[{"class":"IEX"}]}', "finish_reason": "stop"}],
                "usage": {}}

    monkeypatch.setattr(L, "_post_json", fake_post)
    return seen


def test_default_request_has_no_penalty_keys(monkeypatch):
    seen = _capture(monkeypatch)
    L.call_llm("p", base_url="http://x/v1", model="m", temperature=0.0)
    # neutral defaults must leave the request unchanged (no new keys)
    assert "repetition_penalty" not in seen
    assert "frequency_penalty" not in seen
    assert "presence_penalty" not in seen


def test_repetition_penalty_passes_through(monkeypatch):
    seen = _capture(monkeypatch)
    L.call_llm("p", base_url="http://x/v1", model="m",
               repetition_penalty=1.1)
    assert seen["repetition_penalty"] == 1.1


def test_frequency_and_presence_pass_through(monkeypatch):
    seen = _capture(monkeypatch)
    L.call_llm("p", base_url="http://x/v1", model="m",
               frequency_penalty=0.5, presence_penalty=0.3)
    assert seen["frequency_penalty"] == 0.5
    assert seen["presence_penalty"] == 0.3


def test_neutral_values_explicitly_omitted(monkeypatch):
    seen = _capture(monkeypatch)
    L.call_llm("p", base_url="http://x/v1", model="m",
               repetition_penalty=1.0, frequency_penalty=0.0,
               presence_penalty=0.0)
    assert "repetition_penalty" not in seen
    assert "frequency_penalty" not in seen
    assert "presence_penalty" not in seen


def test_config_defaults_are_neutral():
    import config
    assert float(getattr(config, "LLM_REPETITION_PENALTY", 1.0)) == 1.0
    assert float(getattr(config, "LLM_FREQUENCY_PENALTY", 0.0)) == 0.0
    assert float(getattr(config, "LLM_PRESENCE_PENALTY", 0.0)) == 0.0
