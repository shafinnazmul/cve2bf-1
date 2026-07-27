#!/usr/bin/env python3
"""The administrator manual, served inside the application.

    GET /manual           the manual rendered as an HTML page
    GET /manual/download  the manual's markdown source as a file

The renderer below is a small, deterministic markdown-to-HTML converter for
exactly the constructs the manual uses (headings, paragraphs, bold, inline
code, fenced code blocks, links, bullet lists, and tables). It is
dependency-free on purpose, so the manual renders identically offline.
"""

import html as htmllib
import re
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, HTMLResponse

import ui_common

router = APIRouter(prefix="/manual", tags=["manual"])

MANUAL_PATH = Path(__file__).resolve().parent / "ADMIN_MANUAL.md"
GLOSSARY_PATH = Path(__file__).resolve().parent / "GLOSSARY.md"


def _inline(text: str) -> str:
    text = htmllib.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2">\1</a>',
                  text)
    return text


def render_markdown(md: str) -> str:
    out, i, lines = [], 0, md.splitlines()
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1
            out.append("<pre><code>"
                       + htmllib.escape("\n".join(block)) + "</code></pre>")
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            n = len(m.group(1))
            out.append(f"<h{n}>{_inline(m.group(2))}</h{n}>")
            i += 1
            continue
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i])
                i += 1
            body = []
            for r_i, r in enumerate(rows):
                cells = [c.strip() for c in r.strip().strip("|").split("|")]
                if r_i == 1 and all(re.fullmatch(r":?-{3,}:?", c or "---")
                                    for c in cells):
                    continue
                tag = "th" if r_i == 0 else "td"
                body.append("<tr>" + "".join(
                    f"<{tag}>{_inline(c)}</{tag}>" for c in cells) + "</tr>")
            out.append("<table>" + "".join(body) + "</table>")
            continue
        if re.match(r"^\s*[-*]\s+", line):
            items = []
            while i < len(lines) and re.match(r"^\s*[-*]\s+", lines[i]):
                items.append("<li>"
                             + _inline(re.sub(r"^\s*[-*]\s+", "", lines[i]))
                             + "</li>")
                i += 1
            out.append("<ul>" + "".join(items) + "</ul>")
            continue
        if not line.strip():
            i += 1
            continue
        para = []
        while i < len(lines) and lines[i].strip() \
                and not lines[i].startswith(("#", "|", "```")) \
                and not re.match(r"^\s*[-*]\s+", lines[i]):
            para.append(lines[i].strip())
            i += 1
        out.append("<p>" + _inline(" ".join(para)) + "</p>")
    return "\n".join(out)


PAGE_TMPL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>cve2bf Administrator Manual</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/static/styles.css">
</head><body>
__NAV__
<div class="doc-shell">
  <div class="glass-panel doc-body">
    <a class="ghost-btn doc-dl" href="/manual/download">download as markdown</a>
__BODY__
  </div>
  __FOOTER__
</div>
</body></html>"""


@router.get("", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse)
def manual_page():
    md = MANUAL_PATH.read_text(encoding="utf-8")
    return (PAGE_TMPL
            .replace("__NAV__", ui_common.nav_html("manual"))
            .replace("__FOOTER__", ui_common.footer_html())
            .replace("__BODY__", render_markdown(md)))


@router.get("/download")
def manual_download():
    return FileResponse(MANUAL_PATH, media_type="text/markdown",
                        filename="ADMIN_MANUAL.md")


glossary_router = APIRouter(prefix="/glossary", tags=["glossary"])


@glossary_router.get("", response_class=HTMLResponse)
@glossary_router.get("/", response_class=HTMLResponse)
def glossary_page():
    md = GLOSSARY_PATH.read_text(encoding="utf-8")
    page = (PAGE_TMPL
            .replace("__NAV__", ui_common.nav_html("glossary"))
            .replace("__FOOTER__", ui_common.footer_html())
            .replace("__BODY__", render_markdown(md)))
    return page.replace("/manual/download", "/glossary/download")


@glossary_router.get("/download")
def glossary_download():
    return FileResponse(GLOSSARY_PATH, media_type="text/markdown",
                        filename="GLOSSARY.md")
