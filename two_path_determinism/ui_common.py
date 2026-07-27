#!/usr/bin/env python3
"""Shared UI chrome: one navigation bar and one style block for every page.

Every web page in the app (the knowledge-graph explorer and the three
feature interfaces) renders the same top navigation, built here, so the
menus stay consistent by construction: same order, same wording, same
styling, with the active page highlighted. The link order follows the
experiment workflow: generate the empty candidate-slots form, have the
model fill it, generate chains from filled forms and measure identicality;
the explorer, the administrator manual, and the interactive API docs frame
that workflow.

To add a page: append one (path, label, key) row to NAV_LINKS and pass its
key as `active` from the page's module. Nothing else to change.
"""

NAV_LINKS = [
    ("/", "Explorer", "home"),
    ("/slots/ui", "1 · Candidate Slots", "slots"),
    ("/fill/ui", "2 · LLM Slot Filling", "fill"),
    ("/chains/ui", "3 · Chains & Identicality", "chains"),
    ("/empirical/ui", "4 · Empirical Walkthrough", "empirical"),
    ("/empirical/notation", "Notation", "notation"),
    ("/manual", "Admin Manual", "manual"),
    ("/glossary", "Glossary", "glossary"),
    ("/docs", "API Docs", "docs"),
]

# One visibility key per entry, keyed by the entry's nav key. The builder
# reads config at request time, so an entry hidden here disappears from every
# page at once and no page needs to know about it. Every key defaults to True
# (see config._SETTINGS), so the shipped menu is unchanged.
NAV_VISIBILITY_KEYS = {
    "home": "NAV_SHOW_HOME",
    "slots": "NAV_SHOW_SLOTS",
    "fill": "NAV_SHOW_FILL",
    "chains": "NAV_SHOW_CHAINS",
    "empirical": "NAV_SHOW_EMPIRICAL",
    "notation": "NAV_SHOW_NOTATION",
    "manual": "NAV_SHOW_MANUAL",
    "glossary": "NAV_SHOW_GLOSSARY",
    "docs": "NAV_SHOW_DOCS",
}


def nav_is_visible(key: str) -> bool:
    """True when the menu entry `key` is enabled by configuration."""
    import config as _config
    setting = NAV_VISIBILITY_KEYS.get(key)
    if setting is None:
        return True
    return bool(getattr(_config, setting, True))

# DEPRECATED. The navigation is styled once, in static/styles.css, from the
# design tokens; every page links that stylesheet. This constant remains only
# so an out-of-tree caller does not break on import, and it is deliberately
# empty: a page that injected these rules painted a second, disagreeing
# navigation bar, which is exactly the restyling defect W4 removed. Link
# /static/styles.css instead.
NAV_CSS = ""


def footer_html() -> str:
    """The one shared page footer, used by every page of the application.

    Every page carries the same footer; the
    platform and citation lines are removed; only the acknowledgment remains,
    at a larger size, with the supporting organization's name highlighted.
    The markup is built here once so the SPA shell, the document pages
    (manual, glossary, notation), and the empirical walkthrough cannot
    disagree; .app-footer styling lives in static/styles.css.
    """
    return ('<footer class="app-footer"><div class="footer-content" style="text-align: center;"><p class="acknowledgment">Supported by<br><span class="patent-lab">Predictive Analytics and Technology Integration (PATENT) Lab</span><br>Department of Computer Science<br>The University of Alabama</p></div></footer>')


def nav_html(active: str) -> str:
    """The shared navigation bar, with `active` highlighted.

    Entries disabled by configuration are omitted. The markup carries no
    styling: every page links static/styles.css, which is the single place
    .cve2bf-nav is defined.
    """
    links = "".join(
        f'<a href="{path}"{" class=\"active\"" if key == active else ""}>'
        f"{label}</a>"
        for path, label, key in NAV_LINKS if nav_is_visible(key))
    return f'<div class="cve2bf-nav"><span class="brand">cve2bf</span>{links}</div>'


# ---------------------------------------------------------------------------
# Single-page application shell (view layer)
# ---------------------------------------------------------------------------

from pathlib import Path as _Path

_SPA_INDEX = _Path(__file__).resolve().parent / "static" / "index.html"


def spa_page(active: str, route: str) -> str:
    """The SPA shell for one of the application's page routes.

    Every HTML-serving route returns the same static/index.html shell with
    three server-side substitutions: the shared utility navigation with the
    right link marked active, the presentation RUN_MODE read at request time,
    and the initial client-side route. The shell is re-read per request so
    that --reload development picks up template edits.
    """
    import config as _config
    html = _SPA_INDEX.read_text(encoding="utf-8")
    return (html
            .replace("__CVE2BF_NAV__", nav_html(active))
            .replace("__CVE2BF_FOOTER__", footer_html())
            .replace("__CVE2BF_RUNMODE__",
                     str(getattr(_config, "RUN_MODE", "ADMIN")))
            .replace("__CVE2BF_MODEL__",
                     str(getattr(_config, "LLM_MODEL", "")))
            .replace("__CVE2BF_ROUTE__", route))
