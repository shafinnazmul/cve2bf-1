#!/usr/bin/env python3
"""Tests for the administrator manual route and the shared navigation.

Run:  python -m pytest test_manual_and_nav.py -q
"""

import re

from fastapi import FastAPI
from fastapi.testclient import TestClient

import manual_api
import ui_common


def _client():
    app = FastAPI()
    app.include_router(manual_api.router)
    return TestClient(app)


def test_manual_renders_headings_tables_and_code():
    c = _client()
    r = c.get("/manual")
    assert r.status_code == 200
    assert "Administrator Manual" in r.text
    assert "<table>" in r.text and "<pre><code>" in r.text
    assert 'class="cve2bf-nav"' in r.text
    # the API reference must cover every router prefix
    for needle in ("/slots/generate", "/fill/generate", "/chains/generate",
                   "/manual/download"):
        assert needle in r.text, needle


def test_manual_download():
    c = _client()
    r = c.get("/manual/download")
    assert r.status_code == 200
    assert "ADMIN_MANUAL.md" in r.headers.get("content-disposition", "")


def test_nav_is_consistent_and_marks_active():
    html_home = ui_common.nav_html("home")
    html_fill = ui_common.nav_html("fill")
    # same links in the same order regardless of the active page
    links = re.findall(r'href="([^"]+)"', html_home)
    assert links == [p for p, _l, _k in ui_common.NAV_LINKS]
    assert links == re.findall(r'href="([^"]+)"', html_fill)
    # exactly one active link, and it is the right one
    assert html_fill.count('class="active"') == 1
    assert '/fill/ui"' in html_fill.split('class="active"')[0].rsplit(
        "href=", 1)[1]


def test_every_page_carries_the_shared_nav():
    import app as app_mod
    c = TestClient(app_mod.app)
    for path, key in [("/", "home"), ("/slots/ui", "slots"),
                      ("/fill/ui", "fill"), ("/chains/ui", "chains"),
                      ("/manual", "manual")]:
        r = c.get(path)
        assert r.status_code == 200, path
        assert 'class="cve2bf-nav"' in r.text, path
        assert "__CVE2BF_NAV__" not in r.text, path
