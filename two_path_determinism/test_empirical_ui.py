#!/usr/bin/env python3
"""Tests for the empirical walkthrough interface (W1 to W5).

Client behavior that cannot be executed headlessly is asserted at the level
the server controls: the markup and the script it ships. That is the same
level at which the reported defects lived, so a regression is caught here.
"""
import importlib
import re

import pytest
from fastapi.testclient import TestClient

import config
import empirical_api
import empirical_steps as E
import ui_common


@pytest.fixture()
def client():
    import app as app_mod
    return TestClient(app_mod.app)


@pytest.fixture(autouse=True)
def restore_config():
    """Every test restores the config it touched, so order cannot matter."""
    keys = [k for k in dir(config)
            if k.startswith(("UI_SHOW_", "NAV_SHOW_")) or k == "RUN_MODE"]
    saved = {k: getattr(config, k) for k in keys}
    yield
    for k, v in saved.items():
        setattr(config, k, v)


# ---------------------------------------------------------------------------
# W1: a loader for every request-issuing button
# ---------------------------------------------------------------------------
def test_every_request_button_shows_a_loader():
    page = empirical_api.empirical_ui()
    assert "@keyframes emp-spin" in page and "class=\"spinner\"" in page
    # one shared busy helper, applied to all four request buttons
    assert "function busy(btn, on, waitText)" in page
    for btn in ("btnStart", "btnEvidence", "btnStep", "btnChain"):
        block = page.split(f"$('{btn}').onclick", 1)[1][:900]
        assert "busy(b, true" in block, f"{btn} does not start a loader"
        assert "finally" in block and "busy(b, false)" in block, (
            f"{btn} does not clear its loader on every path")


def test_loader_is_cleared_on_the_error_path():
    """A failed request must not strand the spinner."""
    page = empirical_api.empirical_ui()
    block = page.split("$('btnStep').onclick", 1)[1][:900]
    catch_i, finally_i = block.index("catch(e)"), block.index("finally")
    assert catch_i < finally_i, "finally must follow catch"
    assert "busy(b, false)" in block[finally_i:]


# ---------------------------------------------------------------------------
# W2: evidence collection is inspectable
# ---------------------------------------------------------------------------
def test_evidence_details_names_each_failed_attempt(client, monkeypatch):
    bundle = {
        "advisory_text": "a stack buffer overflow",
        "patch_diff": [{"path": "i2c.c", "sha": "deadbeef"}],
        "fetch_failures": [
            {"source": "github", "url": "https://github.com/x/y/commit/z",
             "reason": "http_404", "detail": "commit not found"}],
    }
    monkeypatch.setattr(empirical_api.evidence_mod, "get_bundle",
                        lambda cve, **kw: (dict(bundle), False))
    sid = client.post("/empirical/session",
                      json={"cve": "CVE-2022-34835"}).json()["session_id"]
    client.post(f"/empirical/session/{sid}/evidence")

    r = client.get(f"/empirical/session/{sid}/evidence/details")
    assert r.status_code == 200
    fails = r.json()["details"]["fetch_failures"]
    assert len(fails) == 1
    assert fails[0]["source"] == "github"
    assert fails[0]["reason"] == "http_404"
    assert "commit not found" in fails[0]["detail"]
    assert fails[0]["url"].endswith("/commit/z")


def test_evidence_details_requires_collection_first(client):
    sid = client.post("/empirical/session",
                      json={"cve": "CVE-2022-34835"}).json()["session_id"]
    assert client.get(
        f"/empirical/session/{sid}/evidence/details").status_code == 409
    assert client.get(
        "/empirical/session/nosuch/evidence/details").status_code == 404


def test_evidence_details_never_leaks_an_answer_encoding_field():
    """The detail view must not reopen the clean-evidence hole."""
    import evidence as ev_mod
    contaminated = {k: "leak" for k in ev_mod.CONTAMINATING_KEYS}
    contaminated["advisory_text"] = "clean"
    stripped = ev_mod.strip_contamination(contaminated)
    detail = E.evidence_details(stripped)
    flat = repr(detail)
    assert "leak" not in flat
    for k in ev_mod.CONTAMINATING_KEYS:
        assert k not in detail


def test_pills_are_operable_and_carry_their_key():
    page = empirical_api.empirical_ui()
    assert 'data-k="' in page and 'role="button"' in page
    assert 'tabindex="0"' in page, "pill must be keyboard reachable"
    assert "onkeydown" in page, "pill must respond to Enter and Space"


# ---------------------------------------------------------------------------
# W3: notation reference and USER-role disclosure gates
# ---------------------------------------------------------------------------
def test_notation_page_explains_the_lookup_expression(client):
    r = client.get("/empirical/notation")
    assert r.status_code == 200
    for needle in ("TABLE_A", "TABLE_H", "=~", "semantic inference",
                   "stopping point"):
        assert needle in r.text, needle
    assert "cve2bf-nav" in r.text, "notation page must carry the shared nav"


def test_step_panel_links_the_notation_reference():
    assert "/empirical/notation" in empirical_api.empirical_ui()


def test_admin_sees_every_internal_element():
    config.RUN_MODE = "ADMIN"
    config.UI_SHOW_STEP_QUERY = False   # ignored under ADMIN by design
    assert all(empirical_api._disclosure_flags().values())


def test_user_role_gates_are_per_element_and_default_enabled():
    config.RUN_MODE = "USER"
    assert all(empirical_api._disclosure_flags().values()), (
        "every disclosure default must be enabled")
    config.UI_SHOW_STEP_QUERY = False
    flags = empirical_api._disclosure_flags()
    assert flags["step_query"] is False
    assert flags["step_mode"] is True, "one key must not gate another element"


def test_disclosure_flags_reach_the_page_and_gate_the_detail_route(client):
    config.RUN_MODE = "USER"
    config.UI_SHOW_STEP_QUERY = False
    page = empirical_api.empirical_ui()
    flags = re.search(r"const SHOW = (\{.*?\});", page).group(1)
    assert '"step_query": false' in flags

    config.UI_SHOW_EVIDENCE_DETAILS = False
    sid = client.post("/empirical/session",
                      json={"cve": "CVE-2022-34835"}).json()["session_id"]
    E.get_session(sid).evidence = {"advisory_text": "x"}
    r = client.get(f"/empirical/session/{sid}/evidence/details")
    assert r.status_code == 403


def test_every_declared_disclosure_key_defaults_true():
    for key in ("UI_SHOW_STEP_QUERY", "UI_SHOW_STEP_MODE", "UI_SHOW_STEP_LAYER",
                "UI_SHOW_SESSION_ID", "UI_SHOW_EVIDENCE_DETAILS",
                "UI_SHOW_STOPPING_POINT"):
        assert config._SETTINGS[key][1] is True, key


# ---------------------------------------------------------------------------
# W4: the navigation does not change, and each entry is configurable
# ---------------------------------------------------------------------------
def test_navigation_is_identical_on_every_page(client):
    """The reported defect: opening the walkthrough restyled the bar."""
    pages = ["/", "/slots/ui", "/fill/ui", "/chains/ui", "/empirical/ui"]
    navs = []
    for path in pages:
        r = client.get(path)
        assert r.status_code == 200, path
        m = re.search(r'<div class="cve2bf-nav">.*?</div>', r.text, re.S)
        assert m, f"{path} carries no shared nav"
        navs.append(re.sub(r'\s+class="active"', "", m.group(0)))
        assert '/static/styles.css' in r.text, f"{path} omits the stylesheet"
    assert len(set(navs)) == 1, "the nav markup differs between pages"


def test_no_page_ships_its_own_navigation_css(client):
    """One stylesheet owns .cve2bf-nav; a second definition is the defect."""
    for path in ["/", "/slots/ui", "/fill/ui", "/chains/ui", "/empirical/ui",
                 "/empirical/notation"]:
        body = client.get(path).text
        head = body.split("</head>")[0]
        assert ".cve2bf-nav{" not in head and ".cve2bf-nav {" not in head, (
            f"{path} redefines the nav style")
        assert "#1f2937" not in head, f"{path} carries the legacy dark nav"


def test_nav_css_shim_is_empty():
    assert ui_common.NAV_CSS == ""


def test_each_menu_entry_has_a_visibility_key_defaulting_true():
    keys = {k for _p, _l, k in ui_common.NAV_LINKS}
    assert keys == set(ui_common.NAV_VISIBILITY_KEYS), (
        "every entry needs its own key")
    for setting in ui_common.NAV_VISIBILITY_KEYS.values():
        assert config._SETTINGS[setting][1] is True, setting


def test_hiding_a_menu_removes_it_from_every_page(client):
    config.NAV_SHOW_DOCS = False
    assert "/docs" not in ui_common.nav_html("home")
    for path in ["/", "/empirical/ui"]:
        nav = re.search(r'<div class="cve2bf-nav">.*?</div>',
                        client.get(path).text, re.S).group(0)
        assert 'href="/docs"' not in nav, path
    config.NAV_SHOW_DOCS = True
    assert 'href="/docs"' in ui_common.nav_html("home")


def test_active_entry_is_marked_once_on_the_walkthrough():
    assert ui_common.nav_html("empirical").count('class="active"') == 1


# ---------------------------------------------------------------------------
# W5: typed, collapsible steps
# ---------------------------------------------------------------------------
def test_each_lookup_type_has_its_own_colour():
    page = empirical_api.empirical_ui()
    classes = ["step-failure", "step-consequence", "step-class",
               "step-operation", "step-cause", "step-opattr",
               "step-opnattr", "step-stopping", "step-crossing"]
    borders = []
    for c in classes:
        m = re.search(r"\." + c + r"\{border-left-color:(#[0-9A-Fa-f]{6})", page)
        assert m, f"{c} has no colour rule"
        borders.append(m.group(1))
        assert f"'{c}'" in page, f"{c} is never assigned by stepClass()"
    # the seven distinct roles are distinguishable; the two operand-attribute
    # families intentionally share the teal role, as does the crossing note
    assert len(set(borders)) >= 6


def test_step_colours_match_the_documented_palette():
    """The application and the documentation must name a role with one hue."""
    page = empirical_api.empirical_ui()
    for cls, hue in [("step-cause", "#B45309"),      # AMBER
                     ("step-operation", "#3730A3"),  # INDIGO
                     ("step-consequence", "#C2410C"),  # BF ORANGE
                     ("step-failure", "#334155"),    # SLATE
                     ("step-opattr", "#0F766E")]:    # TEAL
        assert f".{cls}{{border-left-color:{hue}" in page, cls


def test_steps_are_individually_collapsible():
    page = empirical_api.empirical_ui()
    assert "details.step" in page and "<summary>" in page.replace(" ", "")
    assert "d.open = true" in page, "a new step should arrive expanded"
    assert "createElement('details')" in page


def test_step_class_mapping_covers_every_label_the_engine_emits():
    page = empirical_api.empirical_ui()
    fn = page.split("function stepClass(label)", 1)[1].split("}", 1)[0]
    for prefix in ("FAILURE", "CONSEQUENCE", "CLASS", "OPERATION", "CAUSE",
                   "OP-ATTR", "OPN-ATTR", "STOPPING", "CROSSING"):
        assert f"'{prefix}'" in fn, prefix
