#!/usr/bin/env python3
"""Step 7 tests, layers 1 and 2 (no network).

Layer 1 (unit): coerce_to_chain on a hand-written good JSON conforms; on a
malformed one it yields sTODO_ placeholders that the verifier rejects.
Layer 2 (mock integration): monkeypatch call_llm to return a known-good
Heartbleed chain and assert the generate path returns accepted true; and a
failing model call returns a structured accepted false, never a crash.

Run either way:
    pytest test_generate.py
    python  test_generate.py
"""
import json

from verify_chain import verify_chain
import llm_client as L

# Known-good fixture: the Heartbleed chain, flattened from the catalogue and
# already shown to conform against the real verifier.
GOOD_HEARTBLEED = {
    "cve": "CVE-2014-0160",
    "weaknesses": [
        {"step": 1, "class": "DVR", "cause": "Missing Code",
         "operation": "Verify", "consequence": "Inconsistent Value",
         "is_final": False},
        {"step": 2, "class": "MAD", "cause": "Wrong Size",
         "operation": "Reposition", "consequence": "Overbound Pointer",
         "is_final": False},
        {"step": 3, "class": "MUS", "cause": "Overbound Pointer",
         "operation": "Read", "consequence": "Buffer Over-Read",
         "is_final": True},
    ],
    "failures": [{"class": "IEX"}],
}


# ---- Layer 1: unit -----------------------------------------------------
def test_coerce_good_conforms():
    chain = L.coerce_to_chain(GOOD_HEARTBLEED, "CVE-2014-0160")
    res = verify_chain(chain)
    assert res.conforms, res.report()
    assert not chain["coerce_notes"]


def test_coerce_malformed_yields_stodo_and_is_rejected():
    bad = {"weaknesses": [
        {"step": 1, "class": "NOTACLASS", "cause": "Missing Code",
         "operation": "Verify", "consequence": "Inconsistent Value",
         "is_final": False},
        {"step": 2, "class": "MUS", "cause": "Bogus Cause",
         "operation": "Read", "consequence": "Buffer Over-Read",
         "is_final": True}],
        "failures": [{"class": "IEX"}]}
    chain = L.coerce_to_chain(bad, "CVE-9999-0001")
    placeholders = ([w["class"] for w in chain["weaknesses"]] +
                    [w["cause"] for w in chain["weaknesses"]])
    assert "sTODO_CLASS" in placeholders
    assert "sTODO_CAUSE" in placeholders
    assert chain["coerce_notes"]
    assert not verify_chain(chain).conforms


def test_extract_json_survives_control_tokens():
    messy = ('ok <json>{"cve":"X","weaknesses":[{"step":1,"class":"DVR"}],'
             '"failures":[{"class":"IEX"}]}</json><unused53>from turtle')
    blob = L.extract_first_json(L.strip_control_tokens(messy))
    assert json.loads(blob)["cve"] == "X"


# ---- Layer 2: mock integration (no network) ----------------------------
def test_generate_route_accepts_known_good():
    import app
    app._load_store()  # populates SHAPES (and STORE) so the SHACL gate runs
    saved = app.call_llm
    saved_fetch = app.EVIDENCE_FETCH_ENABLED
    app.EVIDENCE_FETCH_ENABLED = False   # keep this test offline
    app.call_llm = lambda *a, **k: dict(GOOD_HEARTBLEED)
    try:
        out = app.generate_for("CVE-2014-0160")
    finally:
        app.call_llm = saved
        app.EVIDENCE_FETCH_ENABLED = saved_fetch
    assert out["accepted"] is True, json.dumps(out, indent=2)[:1200]
    assert "model" in out["_source"]


def test_generate_route_handles_llm_failure():
    import app
    app._load_store()
    saved = app.call_llm

    def boom(*a, **k):
        raise L.LLMUnreachable("connection refused")

    app.call_llm = boom
    saved_fetch = app.EVIDENCE_FETCH_ENABLED
    app.EVIDENCE_FETCH_ENABLED = False   # keep this test offline
    try:
        out = app.generate_for("CVE-9999-0002")
    finally:
        app.call_llm = saved
        app.EVIDENCE_FETCH_ENABLED = saved_fetch
    assert out["accepted"] is False
    assert out["error_reason"] == "llm_unreachable"


# ---- constrained decoding wiring (no network) --------------------------
def test_chain_schema_has_vocabulary_enums():
    import bf_vocab as V
    schema = L.build_chain_schema()
    w = schema["properties"]["weaknesses"]["items"]["properties"]
    assert set(w["class"]["enum"]) == set(V.WEAKNESS_CLASSES)
    assert set(w["operation"]["enum"]) == set(V.ALL_OPERATIONS)
    assert set(w["cause"]["enum"]) == set(V.ALL_CAUSE_VALUES)
    assert set(w["consequence"]["enum"]) == set(V.ALL_CONSEQUENCE_VALUES)
    f = schema["properties"]["failures"]["items"]["properties"]
    assert set(f["class"]["enum"]) == set(V.FAILURE_CLASSES)


def test_call_llm_injects_response_format_when_schema_given():
    captured = {}

    def fake_post(url, payload, timeout):
        captured["payload"] = payload
        return {"choices": [{"text": json.dumps(GOOD_HEARTBLEED)}]}

    saved = L._post_json
    L._post_json = fake_post
    try:
        L.call_llm("p", base_url="http://x/v1", model="m",
                   json_schema=L.build_chain_schema())
    finally:
        L._post_json = saved
    rf = captured["payload"].get("response_format")
    assert rf is not None
    assert rf["type"] == "json_schema"
    assert "schema" in rf["json_schema"]


def test_call_llm_omits_response_format_when_no_schema():
    captured = {}

    def fake_post(url, payload, timeout):
        captured["payload"] = payload
        return {"choices": [{"text": json.dumps(GOOD_HEARTBLEED)}]}

    saved = L._post_json
    L._post_json = fake_post
    try:
        L.call_llm("p", base_url="http://x/v1", model="m")
    finally:
        L._post_json = saved
    assert "response_format" not in captured["payload"]


def test_journey_log_records_full_lifecycle(tmp_path=None):
    import journey
    import app
    app._load_store()
    # redirect the log to a temp dir and force a known run id
    import tempfile
    d = tmp_path or tempfile.mkdtemp()
    journey.LOG_DIR = __import__("pathlib").Path(str(d))
    journey.RUN_ID = "testrun"
    saved = app.call_llm
    saved_fetch = app.EVIDENCE_FETCH_ENABLED
    app.EVIDENCE_FETCH_ENABLED = False   # keep this test offline
    app.call_llm = lambda *a, **k: dict(GOOD_HEARTBLEED)
    try:
        out = app.generate_for("CVE-2014-0160")
    finally:
        app.call_llm = saved
        app.EVIDENCE_FETCH_ENABLED = saved_fetch
    assert "request_id" in out
    lines = journey.logfile().read_text(encoding="utf-8").strip().splitlines()
    stages = [json.loads(ln)["stage"] for ln in lines]
    for expected in ("request_received", "evidence_resolved",
                     "exemplars_selected", "prompt_built", "llm_request",
                     "llm_response", "coerced", "gate", "decision"):
        assert expected in stages, (expected, stages)
    # every event shares the one request id
    rids = {json.loads(ln)["request_id"] for ln in lines}
    assert rids == {out["request_id"]}


# ---- evidence layer (mocked HTTP, no network) --------------------------
def test_ssrf_allowlist():
    import evidence as E
    assert E.is_allowed_url("https://services.nvd.nist.gov/rest/json/cves/2.0")
    assert E.is_allowed_url("https://github.com/o/r/commit/abc")
    assert E.is_allowed_url("https://raw.githubusercontent.com/o/r/sha/f.c")
    assert not E.is_allowed_url("http://github.com/o/r")           # not https
    assert not E.is_allowed_url("https://evil.example.com/x")      # off-list
    assert not E.is_allowed_url("https://127.0.0.1/x")             # loopback
    assert not E.is_allowed_url("https://169.254.169.254/latest")  # link-local
    assert not E.is_allowed_url("https://10.0.0.5/x")              # private


def test_nvd_parse_and_cache():
    import evidence as E
    E.clear_cache()
    calls = {"n": 0}
    canned = json.dumps({"vulnerabilities": [{"cve": {
        "id": "CVE-2014-0160",
        "descriptions": [{"lang": "en", "value": "A TLS heartbeat over-read."}],
        "references": [{"url": "https://github.com/openssl/openssl/commit/x"}]}}]})

    def fake_get(url, timeout=20.0, headers=None, **kw):
        calls["n"] += 1
        return canned

    saved = E._http_get
    E._http_get = fake_get
    try:
        a = E.fetch_nvd_advisory("CVE-2014-0160")
        b = E.fetch_nvd_advisory("CVE-2014-0160")   # cached, no 2nd call
    finally:
        E._http_get = saved
    assert "heartbeat over-read" in a["advisory_text"]
    assert calls["n"] == 1
    assert a == b


def test_github_patch_url_and_fetch():
    import evidence as E
    E.clear_cache()
    target, kind = E._to_fetch_target(
        "https://github.com/openssl/openssl/commit/96db90#diff-abcL1462")
    assert kind == "patch_diff"
    assert target.endswith(".patch") and "#" not in target

    def fake_get(url, timeout=20.0, headers=None, **kw):
        return "--- a/ssl/d1_both.c\n+++ b/ssl/d1_both.c\n@@ length check @@"

    saved = E._http_get
    E._http_get = fake_get
    try:
        art = E.fetch_github_artifact(
            "https://github.com/openssl/openssl/commit/96db90")
    finally:
        E._http_get = saved
    assert "patch_diff" in art and "length check" in art["patch_diff"]


def test_reference_tags_prioritize_and_gitlab_patch():
    """Modeled on CVE-2022-34835: the Vendor Advisory outranks untagged
    references for the advisory-page budget, and a GitLab instance commit
    (source.denx.de) plus a cgit commit resolve to fetchable patches."""
    import evidence as E
    E.clear_cache()
    # target mapping: GitLab path form and cgit form
    tgt, kind = E._to_fetch_target(
        "https://source.denx.de/u-boot/u-boot/-/commit/8f8c04bf1ebbd2f72f1")
    assert kind == "patch_diff" and tgt.endswith(".patch")
    tgt2, kind2 = E._to_fetch_target(
        "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/"
        "commit/?id=abcdef123456")
    assert kind2 == "patch_diff" and "/patch/?id=abcdef123456" in tgt2
    assert E._to_fetch_target("https://cert-portal.siemens.com/x.html") == \
        (None, None)

    canned = json.dumps({"vulnerabilities": [{"cve": {
        "id": "CVE-2022-34835",
        "descriptions": [{"lang": "en",
                          "value": "integer signedness error in i2c md"}],
        "references": [
            {"url": "https://cert-portal.siemens.com/productcert/x.html"},
            {"url": "https://github.com/u-boot/u-boot/commit/8f8c04b",
             "tags": ["Exploit", "Patch", "Third Party Advisory"]},
            {"url": "https://lists.debian.org/debian-lts-announce/msg1.html"},
            {"url": "https://lists.denx.de/pipermail/u-boot/486113.html",
             "tags": ["Exploit", "Patch", "Vendor Advisory"]},
            {"url": "https://source.denx.de/u-boot/u-boot/-/commit/8f8c04b",
             "tags": ["Patch", "Vendor Advisory"]},
        ]}}]})
    fetched = []

    def fake_get(url, timeout=20.0, headers=None, **kw):
        fetched.append(url)
        if "services.nvd.nist.gov" in url:
            return canned
        if url.endswith(".patch"):
            return "--- a/cmd/i2c.c\n+++ b/cmd/i2c.c\n@@ signedness @@"
        return "<html><body>advisory text body</body></html>"

    saved = E._http_get
    E._http_get = fake_get
    try:
        bundle = E.build_bundle("CVE-2022-34835", max_links=2,
                                advisory_pages=2)
    finally:
        E._http_get = saved
    # both commit references became patches (GitHub and the GitLab instance)
    pd = bundle.get("patch_diff")
    n_patches = len(pd) if isinstance(pd, list) else (1 if pd else 0)
    assert n_patches == 2, bundle.get("fetch_failures")
    # the Vendor Advisory mailing list won an advisory-page slot ahead of
    # the untagged references, which compete only for the remaining slot
    adv_urls = [p["url"] for p in bundle.get("advisory_pages", [])]
    assert "https://lists.denx.de/pipermail/u-boot/486113.html" in adv_urls
    assert adv_urls[0] == "https://lists.denx.de/pipermail/u-boot/486113.html"
    # tags are forwarded to the prompt and supersede the bare URL list
    from llm_client import _render_evidence
    rendered = _render_evidence(bundle)
    assert "[Exploit; Patch; Vendor Advisory]" in rendered
    E.clear_cache()


def test_enrich_strips_contamination():
    import evidence as E
    E.clear_cache()

    def fake_get(url, timeout=20.0, headers=None, **kw):
        if "services.nvd" in url or "nvd.nist" in url:
            return json.dumps({"vulnerabilities": [{"cve": {
                "descriptions": [{"lang": "en", "value": "neutral advisory"}],
                "references": []}}]})
        return "PATCH BODY"

    saved = E._http_get
    E._http_get = fake_get
    try:
        base = {"generated_description": "DVR -> MAD -> MUS ...",
                "definitions": {"DVR": "..."}, "code_locations": ["f.c#L1"]}
        out = E.enrich(base, "CVE-2014-0160",
                       links=["https://github.com/o/r/commit/abc"],
                       fetch_nvd=True)
    finally:
        E._http_get = saved
    assert "advisory_text" in out and "patch_diff" in out
    for banned in ("generated_description", "definitions", "chain_links_raw",
                   "weaknesses", "source_url"):
        assert banned not in out


def test_clean_evidence_for_removes_answer_fields():
    import app
    app._load_catalogue()
    assert app.CATALOGUE, "catalogue must load for this test"
    app.EVIDENCE_FETCH_ENABLED = False
    app.LLM_CLEAN_EVIDENCE = True
    clean = app.evidence_for("CVE-2014-0160") or {}
    for banned in ("generated_description", "chain_links_raw", "definitions",
                   "source_url"):
        assert banned not in clean, (banned, list(clean.keys()))
    app.LLM_CLEAN_EVIDENCE = False
    dirty = app.evidence_for("CVE-2014-0160") or {}
    assert "generated_description" in dirty
    app.LLM_CLEAN_EVIDENCE = True  # restore default



def test_journey_mask_secrets():
    import config
    import journey
    saved = config.GITHUB_TOKEN
    config.GITHUB_TOKEN = "ghp_SECRETSECRET123"
    try:
        masked = journey.mask({
            "GITHUB_TOKEN": "ghp_SECRETSECRET123",
            "nvd_api_key": "abcd-efgh",
            "Authorization": "Bearer ghp_SECRETSECRET123",
            "url": "https://api.example.com/x?apiKey=abcd-efgh&z=1",
            "note": "token ghp_SECRETSECRET123 embedded in prose",
            "nested": {"apiKey": "abcd-efgh", "plain": "keep-me"},
            "plain": "keep-me",
        })
    finally:
        config.GITHUB_TOKEN = saved
    blob = json.dumps(masked)
    assert "ghp_SECRETSECRET123" not in blob
    assert "abcd-efgh" not in blob
    assert masked["GITHUB_TOKEN"] == journey.MASK
    assert masked["nvd_api_key"] == journey.MASK
    assert masked["nested"]["apiKey"] == journey.MASK
    assert masked["plain"] == "keep-me"
    assert masked["nested"]["plain"] == "keep-me"


def test_dynamic_host_policy():
    import evidence as E
    # off the seed list, blocked by default
    assert not E.is_allowed_url("https://security.vendor.example/adv/1")
    # allowed once the CVE's own references name that host
    assert E.is_allowed_url("https://security.vendor.example/adv/1",
                            extra_hosts={"security.vendor.example"})
    # the SSRF guard is never bypassed by the dynamic list
    assert not E.is_allowed_url("http://security.vendor.example/adv/1",
                                extra_hosts={"security.vendor.example"})
    assert not E.is_allowed_url("https://10.0.0.5/x",
                                extra_hosts={"10.0.0.5"})
    assert not E.is_allowed_url("https://user:pw@github.com/o/r/commit/a")
    # hosts_of derives the dynamic list from reference URLs
    hosts = E.hosts_of(["https://security.vendor.example/adv/1",
                        "https://github.com/o/r/commit/a"])
    assert "security.vendor.example" in hosts and "github.com" in hosts


def test_bundle_fetch_failure_noted_in_prompt():
    import evidence as E
    E.clear_cache()

    def fake_get(url, timeout=20.0, headers=None, **kw):
        if "services.nvd" in url:
            return json.dumps({"vulnerabilities": [{"cve": {
                "descriptions": [{"lang": "en", "value": "neutral advisory"}],
                "references": []}}]})
        raise E.FetchHTTPError("404: gone")

    saved = E._http_get
    E._http_get = fake_get
    try:
        bundle = E.build_bundle(
            "CVE-9999-0002", {"code_locations": ["f.c#L1"]},
            links=["https://github.com/o/r/commit/dead"])
    finally:
        E._http_get = saved
    fails = bundle.get("fetch_failures") or []
    assert fails and fails[0]["url"] == "https://github.com/o/r/commit/dead"
    prompt = L.build_prompt("CVE-9999-0002", bundle, exemplars=[])
    assert "could not be retrieved" in prompt
    assert "https://github.com/o/r/commit/dead" in prompt
    assert "neutral advisory" in prompt


def test_bundle_persists_per_cve():
    import evidence as E
    E.clear_cache()
    calls = {"n": 0}

    def fake_get(url, timeout=20.0, headers=None, **kw):
        calls["n"] += 1
        return json.dumps({"vulnerabilities": [{"cve": {
            "descriptions": [{"lang": "en", "value": "adv"}],
            "references": []}}]})

    saved = E._http_get
    E._http_get = fake_get
    try:
        b1, from_store1 = E.get_bundle("CVE-9999-0003", {})
        n_after_first = calls["n"]
        b2, from_store2 = E.get_bundle("CVE-9999-0003", {})
    finally:
        E._http_get = saved
    assert not from_store1 and from_store2
    assert calls["n"] == n_after_first   # the second call fetched nothing
    assert b1 == b2                       # the SAME persisted evidence


def test_fetch_disabled_note_reaches_prompt():
    import app
    app._load_catalogue()
    saved = app.EVIDENCE_FETCH_ENABLED
    app.EVIDENCE_FETCH_ENABLED = False
    app.LLM_CLEAN_EVIDENCE = True
    try:
        ev = app.evidence_for("CVE-2014-0160") or {}
    finally:
        app.EVIDENCE_FETCH_ENABLED = saved
    assert "fetch_note" in ev
    prompt = L.build_prompt("CVE-2014-0160", ev, exemplars=[])
    assert "EVIDENCE LIMITATIONS" in prompt
    assert "fetching is disabled" in prompt


def test_advisory_page_fetched_and_stripped():
    import evidence as E
    E.clear_cache()

    def fake_get(url, timeout=20.0, headers=None, **kw):
        if "services.nvd" in url:
            return json.dumps({"vulnerabilities": [{"cve": {
                "descriptions": [{"lang": "en", "value": "adv"}],
                "references": [
                    {"url": "https://security.vendor.example/adv/1"}]}}]})
        return ("<html><head><style>b{}</style></head><body>"
                "<script>x()</script><h1>Advisory</h1>"
                "<p>stack &amp; overflow details</p></body></html>")

    saved = E._http_get
    E._http_get = fake_get
    try:
        bundle = E.build_bundle("CVE-9999-0004", {}, links=[],
                                dynamic_hosts=True)
    finally:
        E._http_get = saved
    pages = bundle.get("advisory_pages") or []
    assert pages and pages[0]["url"] == "https://security.vendor.example/adv/1"
    text = pages[0]["text"]
    assert "Advisory" in text and "stack & overflow details" in text
    assert "<h1>" not in text and "x()" not in text



def test_strict_verifier_new_rejections():
    from verify_chain import verify_chain
    import copy
    good = dict(GOOD_HEARTBLEED)
    assert verify_chain(good, strict=True).conforms
    b1 = copy.deepcopy(good)
    b1["weaknesses"][0]["cause"] = "Wrong Size"        # fault as root
    assert verify_chain(b1).conforms
    assert not verify_chain(b1, strict=True).conforms
    b2 = copy.deepcopy(good)
    b2["weaknesses"][1]["cause"] = "Erroneous Code"    # code bug mid-chain
    assert verify_chain(b2).conforms
    # SP 800-231 lists (Erroneous Code, Calculate, Wrap Around) as a valid
    # triple and its worked case CVE-2018-5907 carries it mid-chain, so strict
    # mode WARNS (SME-confirm) instead of rejecting.
    r2 = verify_chain(b2, strict=True)
    assert r2.conforms
    assert any("code-defect bug value mid-chain" in v.message
               for v in r2.warnings)
    b2s = copy.deepcopy(good)
    b2s["weaknesses"][1]["cause"] = "Under-Restrictive Policy"  # spec bug
    assert not verify_chain(b2s, strict=True).conforms
    b3 = copy.deepcopy(good)
    b3["weaknesses"][2]["step"] = 5                    # non-consecutive steps
    assert not verify_chain(b3, strict=True).conforms
    b4 = copy.deepcopy(good)
    b4["weaknesses"][1]["cause"] = "Missing Code"      # exempt mid-chain
    assert verify_chain(b4, strict=True).conforms


def test_compare_chains_locations_only():
    import app
    import copy
    ref = dict(GOOD_HEARTBLEED)
    gen = copy.deepcopy(ref)
    gen["weaknesses"][0]["cause"] = "Erroneous Code"
    gen["weaknesses"][2]["operation"] = "Write"
    mm = app.compare_chains(gen, ref)
    assert "step 1 cause" in mm and "step 3 operation" in mm
    # never the expected values
    assert not any("Missing Code" in m or "Read" in m for m in mm)
    gen2 = copy.deepcopy(ref)
    gen2["weaknesses"] = gen2["weaknesses"][:2]
    mm2 = app.compare_chains(gen2, ref)
    assert any(m.startswith("chain length") for m in mm2)
    assert app.compare_chains(copy.deepcopy(ref), ref) == []


def test_chain_status_resolution():
    import app
    assert app.chain_status_of({"chain_status": "NIST verified"}) == "verified"
    assert app.chain_status_of({"chain_status": "reviewer-pending"}) \
        == "provisional"
    assert app.chain_status_of({"chain_status": "SME approved"}) \
        == "sme_approved"
    assert app.chain_status_of(
        {"source_url": "https://samate.nist.gov/BF/x"}) == "verified"
    assert app.chain_status_of({}) == "provisional"


def test_exemplar_pool_by_status_keys():
    import app
    saved = (app.CATALOGUE, app.EXEMPLARS_SEND_VERIFIED,
             app.EXEMPLARS_SEND_PROVISIONAL, app.EXEMPLARS_SEND_SME_APPROVED,
             app.flatten_catalogue_chain)
    app.CATALOGUE = {
        "CVE-1111-0001": {"chain_status": "verified"},
        "CVE-1111-0002": {"chain_status": "provisional"},
        "CVE-1111-0003": {"chain_status": "sme_approved"},
    }
    app.flatten_catalogue_chain = lambda rec: dict(GOOD_HEARTBLEED)
    try:
        app.EXEMPLARS_SEND_VERIFIED = True
        app.EXEMPLARS_SEND_PROVISIONAL = False
        app.EXEMPLARS_SEND_SME_APPROVED = True
        pool = app.exemplar_pool("CVE-9999-0000")
        assert [e["cve"] for e in pool] == ["CVE-1111-0001", "CVE-1111-0003"]
        # the target's own chain is always excluded
        pool2 = app.exemplar_pool("CVE-1111-0001")
        assert [e["cve"] for e in pool2] == ["CVE-1111-0003"]
    finally:
        (app.CATALOGUE, app.EXEMPLARS_SEND_VERIFIED,
         app.EXEMPLARS_SEND_PROVISIONAL, app.EXEMPLARS_SEND_SME_APPROVED,
         app.flatten_catalogue_chain) = saved


def test_batching_respects_budget_and_cap():
    import app
    pool = [{"cve": f"CVE-0-{i}", "evidence": "", "chain": GOOD_HEARTBLEED}
            for i in range(4)]
    saved = (app.PROMPT_CHAR_BUDGET, app.EXEMPLARS_MAX_PER_REQUEST)
    try:
        app.PROMPT_CHAR_BUDGET = 10 ** 9
        app.EXEMPLARS_MAX_PER_REQUEST = 0
        assert len(app._batch_exemplars("CVE-X", None, pool)) == 1
        app.EXEMPLARS_MAX_PER_REQUEST = 1
        assert len(app._batch_exemplars("CVE-X", None, pool)) == 4
        app.EXEMPLARS_MAX_PER_REQUEST = 0
        app.PROMPT_CHAR_BUDGET = len(L.build_prompt("CVE-X", None, [])) + 900
        assert len(app._batch_exemplars("CVE-X", None, pool)) > 1
    finally:
        app.PROMPT_CHAR_BUDGET, app.EXEMPLARS_MAX_PER_REQUEST = saved


def test_nvd_cwe_cvss_extraction():
    import config
    import evidence as E
    E.clear_cache()
    canned = json.dumps({"vulnerabilities": [{"cve": {
        "descriptions": [{"lang": "en", "value": "a heap over-read"}],
        "references": [],
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-125"}]},
                       {"description": [{"lang": "en", "value": "CWE-119"}]}],
        "metrics": {"cvssMetricV31": [{"cvssData": {
            "version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH",
            "vectorString": "CVSS:3.1/AV:N/AC:L"}}]},
    }}]})

    def fake_get(url, timeout=20.0, headers=None, **kw):
        return canned

    saved = E._http_get
    E._http_get = fake_get
    try:
        out = E.fetch_nvd_advisory("CVE-8888-0001")
    finally:
        E._http_get = saved
    assert out["cwe_mappings"] == ["CWE-125", "CWE-119"]
    assert out["cvss"]["baseScore"] == 7.5
    prompt = L.build_prompt("CVE-8888-0001", out, [])
    assert "CWE-125" in prompt and "7.5" in prompt
    assert "context only" in prompt


def test_feedback_loop_converges_and_diagnosis_written():
    import app
    import journey
    import copy
    import tempfile
    import pathlib
    app._load_store()
    wrong = copy.deepcopy(GOOD_HEARTBLEED)
    wrong["weaknesses"][0]["cause"] = "Under-Restrictive Policy"  # a bug, accepted
    answers = [dict(wrong), dict(GOOD_HEARTBLEED)]
    calls = {"n": 0}

    def fake_llm(*a, **k):
        calls["n"] += 1
        return dict(answers[min(calls["n"] - 1, 1)])

    d = pathlib.Path(tempfile.mkdtemp())
    saved = (app.call_llm, app.EVIDENCE_FETCH_ENABLED,
             app.FEEDBACK_GATE_ENABLED, app.FEEDBACK_MAX_ROUNDS,
             app.DIAGNOSIS_REPORT_ENABLED, app.DIAGNOSIS_DIR,
             app.reference_chain_for)
    app.call_llm = fake_llm
    app.EVIDENCE_FETCH_ENABLED = False
    app.FEEDBACK_GATE_ENABLED = True
    app.FEEDBACK_MAX_ROUNDS = 3
    app.DIAGNOSIS_REPORT_ENABLED = True
    app.DIAGNOSIS_DIR = d
    app.reference_chain_for = lambda cve: (dict(GOOD_HEARTBLEED), "verified")
    try:
        out = app.generate_for("CVE-2014-0160")
    finally:
        (app.call_llm, app.EVIDENCE_FETCH_ENABLED, app.FEEDBACK_GATE_ENABLED,
         app.FEEDBACK_MAX_ROUNDS, app.DIAGNOSIS_REPORT_ENABLED,
         app.DIAGNOSIS_DIR, app.reference_chain_for) = saved
    assert calls["n"] == 2                       # initial + one feedback round
    assert out["reference_match"] is True
    assert out["accepted"] is True
    assert any(r.startswith("feedback") for r in out["rounds"])
    files = list(d.glob("MAP-DIAGNOSIS-REPORT_CVE-2014-0160_*.md"))
    assert len(files) == 1
    body = files[0].read_text(encoding="utf-8")
    assert "MATCH" in body and journey.RUN_ID in files[0].name


def test_diagnosis_toggle_off_writes_nothing():
    import app
    import copy
    import tempfile
    import pathlib
    app._load_store()
    d = pathlib.Path(tempfile.mkdtemp())
    saved = (app.call_llm, app.EVIDENCE_FETCH_ENABLED,
             app.DIAGNOSIS_REPORT_ENABLED, app.DIAGNOSIS_DIR)
    app.call_llm = lambda *a, **k: dict(GOOD_HEARTBLEED)
    app.EVIDENCE_FETCH_ENABLED = False
    app.DIAGNOSIS_REPORT_ENABLED = False
    app.DIAGNOSIS_DIR = d
    try:
        out = app.generate_for("CVE-2014-0160")
    finally:
        (app.call_llm, app.EVIDENCE_FETCH_ENABLED,
         app.DIAGNOSIS_REPORT_ENABLED, app.DIAGNOSIS_DIR) = saved
    assert out["accepted"] is True
    assert "diagnosis_report" not in out
    assert list(d.glob("*.md")) == []


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in tests:
        try:
            fn()
            print("PASS", fn.__name__)
        except AssertionError as exc:
            failures += 1
            print("FAIL", fn.__name__, "->", str(exc)[:300])
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print("ERROR", fn.__name__, "->", repr(exc)[:300])
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    raise SystemExit(1 if failures else 0)
