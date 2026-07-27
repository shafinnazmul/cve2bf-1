#!/usr/bin/env python3
"""Pinning: select one representative version from many stochastic LLM runs.

An LLM produces k outputs for the same input; to carry one output downstream
(the canonical filled form, or the canonical evidence-based chain) a single
version must be chosen by a rule that is deterministic, representative, and
auditable. The rule here is modal-then-medoid:

  1. Canonicalize the k outputs and count exact variants.
  2. If one variant is strictly the most frequent, pin it (the mode, the
     single most likely output; the point estimate under 0-1 loss).
  3. Otherwise (a tie for the mode, or every output distinct) pin the medoid:
     the output with the greatest total similarity to all the others, the
     most central actual member of the set under the chosen similarity. A
     medoid, unlike a mean, is a real output, which matters because two
     chains cannot be averaged into a valid chain.
  4. Break any residual tie deterministically: the lexicographically smallest
     canonical serialization, then the earliest run identifier.

The selection records its method, the modal share or medoid centrality, and
the full variant distribution, so a reviewer can see why this version was
pinned and how much support it had.

Two similarities are used, matching the two artifact kinds:
  - filled forms: the fraction of the scored slots on which two matrices
    agree (an exact-match-per-slot similarity);
  - chains: the structural similarity S already defined in identicality.py
    (graded field overlap under optimal weakness alignment).
"""

import json
from itertools import combinations
from typing import Any, Callable, Dict, List, Optional, Tuple

import identicality as idn


# ---------------------------------------------------------------------------
# Generic modal-then-medoid selection
# ---------------------------------------------------------------------------

def _select(items: List[Any],
            canonical: Callable[[Any], str],
            similarity: Callable[[Any, Any], float],
            run_id: Callable[[Any], str]) -> Dict[str, Any]:
    k = len(items)
    if k == 0:
        raise ValueError("no items to pin")
    keys = [canonical(it) for it in items]
    # variant distribution
    variants: Dict[str, List[int]] = {}
    for i, key in enumerate(keys):
        variants.setdefault(key, []).append(i)
    ordered = sorted(variants.items(),
                     key=lambda kv: (-len(kv[1]), kv[0]))  # freq desc, then key
    top_key, top_idx = ordered[0]
    top_n = len(top_idx)
    n_variants = len(variants)
    modal_share = top_n / k

    if k == 1:
        method, chosen = "single", 0
    elif top_n > 1 and (len(ordered) == 1 or len(ordered[1][1]) < top_n):
        # a strict mode exists: pick the earliest run carrying it
        method = "mode"
        chosen = min(top_idx, key=lambda i: run_id(items[i]))
    else:
        # no strict mode: medoid under the similarity, then deterministic tie-break
        method = "medoid"
        centrality = []
        for i in range(k):
            tot = sum(similarity(items[i], items[j])
                      for j in range(k) if j != i)
            centrality.append(tot)
        best = max(centrality)
        tied = [i for i in range(k) if centrality[i] == best]
        chosen = min(tied, key=lambda i: (keys[i], run_id(items[i])))

    return {
        "method": method,
        "chosen_index": chosen,
        "chosen_run_id": run_id(items[chosen]),
        "k": k,
        "n_variants": n_variants,
        "modal_share": round(modal_share, 4),
        "chosen_variant_size": len(variants[keys[chosen]]),
        "variant_distribution": sorted(
            ({"size": len(idx), "run_ids":
              sorted(run_id(items[i]) for i in idx)}
             for idx in variants.values()),
            key=lambda d: (-d["size"], d["run_ids"][0])),
    }


# ---------------------------------------------------------------------------
# Filled forms
# ---------------------------------------------------------------------------

def _fill_run_id(doc: Dict[str, Any]) -> str:
    return str(doc.get("fill", {}).get("run_id") or "")


def _fill_canonical(doc: Dict[str, Any]) -> str:
    return json.dumps(idn.fill_axis_values(doc), sort_keys=True)


def _fill_similarity(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    ma, mb = idn.fill_axis_values(a), idn.fill_axis_values(b)
    agree = sum(1 for ax in idn.FILL_AXES if ma[ax] == mb[ax])
    return agree / len(idn.FILL_AXES)


def pin_fill(filled_docs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Pin one filled form from the CVE's fill runs. Returns the selection
    record plus the pinned document."""
    sel = _select(filled_docs, _fill_canonical, _fill_similarity,
                  _fill_run_id)
    sel["kind"] = "fill"
    sel["cve"] = filled_docs[sel["chosen_index"]].get("cve")
    sel["pinned_document"] = filled_docs[sel["chosen_index"]]
    return sel


# ---------------------------------------------------------------------------
# Chains (evidence-based or slots-based; same canonical form)
# ---------------------------------------------------------------------------

def _chain_run_id(entry: Dict[str, Any]) -> str:
    r = entry.get("run", {})
    return str(r.get("chain_sha256") or r.get("generated_at") or "")


def _chain_canonical(entry: Dict[str, Any]) -> str:
    return idn.canonical_key(entry.get("chain", {}))


def _chain_similarity(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    return idn.structural_similarity(a.get("chain", {}), b.get("chain", {}))


def pin_chain(chain_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Pin one chain from a set of chain entries ({chain, run})."""
    sel = _select(chain_entries, _chain_canonical, _chain_similarity,
                  _chain_run_id)
    sel["kind"] = "chain"
    sel["pinned_chain"] = chain_entries[sel["chosen_index"]].get("chain")
    sel["pinned_run"] = chain_entries[sel["chosen_index"]].get("run")
    return sel


def pin_chain_group_file(groups: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Pin one chain across every real (non-mock) chain in a cumulative
    chains file (a list of matrix groups). Mock chains are excluded; if only
    mock chains exist, returns None."""
    entries = [e for g in groups for e in g.get("chains", [])
               if not e.get("run", {}).get("mock")]
    if not entries:
        return None
    return pin_chain(entries)
