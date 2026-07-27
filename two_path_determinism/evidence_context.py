#!/usr/bin/env python3
"""Shared advisory-and-code evidence context for the model-facing features.

The original generation path (POST /generate in app.py) has always fetched
the full evidence bundle up front: the NVD advisory, the referenced advisory
pages, and the fix code (the patch diff, which shows the code with the bug
and the code as fixed) via evidence.get_bundle, then rendered it into the
prompt. The slot-filling and chain-from-slots features initially sent only
the CVE record's own metadata. This module restores parity: both features
now draw the same bundle through one shared gatherer, so the model filling
the candidate-slots form and the model generating a chain from a filled form
see the same advisory and code evidence the original path provides.

One gatherer, two switches:
- EVIDENCE_FETCH_ENABLED (existing, global): whether live fetching is
  allowed at all. When false, the model is told the limitation explicitly
  (fetch_note), exactly as the original path does.
- FILL_USE_EVIDENCE / CHAIN_USE_EVIDENCE (new, per feature, default true):
  whether the feature includes the evidence bundle in its prompt. Turning a
  feature's switch off reproduces its earlier record-metadata-only behavior,
  kept as a recorded experimental condition, because adding evidence changes
  the measured construct and the two conditions must never be conflated.

The rendering reuses llm_client's evidence renderer verbatim, so all three
model-facing prompts state evidence, and state what could NOT be fetched, in
one identical format. Contamination stripping is inherited from
evidence.get_bundle / strip_contamination and is never bypassed.
"""

import hashlib
from typing import Any, Dict, Optional, Tuple

import config
import evidence as evidence_mod
from llm_client import _render_evidence as render_evidence


def gather(cve_id: str, metadata: Optional[Dict[str, Any]],
           use_evidence: bool, log=None) -> Tuple[Optional[str], Dict[str, Any]]:
    """Return (rendered_evidence_text, provenance) for one CVE.

    - use_evidence False: (None, provenance noting the feature switch), the
      feature's earlier record-metadata-only condition.
    - fetching disabled: contamination-stripped base plus an explicit
      fetch_note limitation, rendered; nothing leaves the machine.
    - fetching enabled: the per-CVE persistent bundle (advisory text,
      referenced advisory pages, patch diff with the buggy and fixed code,
      tagged references, fetch failures), rendered.

    The provenance block is written into the calling feature's output
    document so every run records exactly which evidence condition it ran
    under and a hash of the evidence text the model saw.
    """
    md = metadata or {}
    if not use_evidence:
        return None, {"evidence_used": False,
                      "reason": "feature evidence switch off"}

    base: Dict[str, Any] = {}
    if md.get("description"):
        base["description"] = md["description"]
    links = [u for u in (md.get("references") or []) if isinstance(u, str)]

    if not bool(getattr(config, "EVIDENCE_FETCH_ENABLED", False)):
        bundle = evidence_mod.strip_contamination(base)
        bundle["fetch_note"] = (
            "Live evidence fetching is disabled. The referenced advisory "
            "pages and the fix code could not be retrieved; only the "
            "record's own description and references are available.")
        text = render_evidence(bundle)
        return text, {
            "evidence_used": True, "fetched": False,
            "reason": "EVIDENCE_FETCH_ENABLED=false",
            "evidence_sha256": hashlib.sha256(text.encode()).hexdigest(),
        }

    bundle, from_store = evidence_mod.get_bundle(
        cve_id, base, links,
        nvd_key=config.NVD_API_KEY, gh_token=config.GITHUB_TOKEN,
        max_links=int(getattr(config, "EVIDENCE_MAX_LINKS", 3)),
        advisory_pages=int(getattr(config, "EVIDENCE_ADVISORY_PAGES", 2)),
        dynamic_hosts=bool(getattr(config, "EVIDENCE_DYNAMIC_HOSTS", True)),
        log=log)
    text = render_evidence(bundle)
    return text, {
        "evidence_used": True, "fetched": True, "from_store": bool(from_store),
        "bundle_keys": sorted(bundle.keys()),
        "n_fetch_failures": len(bundle.get("fetch_failures") or []),
        "evidence_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }
