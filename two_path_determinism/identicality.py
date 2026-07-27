#!/usr/bin/env python3
"""Identicality metrics over generated BF chains (pure logic).

With the generation configuration pinned, how identical are the chains
generated repeatedly from one slot-matrix? The metric suite, per
slot-matrix group of k chains:

  M1  Exact determinism D      mean over the C(k,2) chain pairs of the
                               indicator [canonical(a) == canonical(b)].
  M2  Structural similarity S  mean pairwise field-level agreement under
                               optimal sequence alignment of the weakness
                               lists (Levenshtein with per-field partial
                               credit) plus the failure multiset:
                               S(a,b) = matched_fields /
                                        (F * max(|Wa|,|Wb|) + max(|Fa|,|Fb|))
                               with F = 5 fields per weakness (class, cause,
                               operation, consequence, is_final).
  M3  Per-axis agreement       pairwise agreement restricted to the
                               registry's chain-level and positional axes:
                               chain length, failure set, and the root and
                               sink values of class, cause, operation,
                               consequence. Ties the result directly to the
                               determinism dimensions of candidate_slots.
  M4  Variant profile          the number of distinct canonical chains,
                               the modal share (largest variant count / k),
                               and the normalized Shannon entropy
                               H / log2(k) (0 when every run agrees; k>=2).

Canonicalization strips run metadata, coercion notes, and every
non-taxonomic field, so two chains compare on their BF content only.
Mock-generated chains are never pooled with real chains: groups are
split by the entry's mock flag and reported separately.

Wilson 95% intervals accompany every proportion; pairs within one group are
not independent, so the interval is reported as descriptive, and the batch
level aggregates by group means (one value per group) to avoid pooling
dependent pairs (the standard cluster-respecting summary).
"""

import csv
import json
import math
from collections import Counter
from itertools import combinations
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

WEAKNESS_FIELDS = ("class", "cause", "operation", "consequence", "is_final")


# ---------------------------------------------------------------------------
# Canonical form
# ---------------------------------------------------------------------------

def canonical_chain(chain: Dict[str, Any]) -> Dict[str, Any]:
    ws = []
    for w in chain.get("weaknesses", []) or []:
        ws.append({f: w.get(f) for f in WEAKNESS_FIELDS})
    fails = sorted(str((f or {}).get("class"))
                   for f in chain.get("failures", []) or [])
    return {"weaknesses": ws, "failures": fails}


def canonical_key(chain: Dict[str, Any]) -> str:
    return json.dumps(canonical_chain(chain), sort_keys=True,
                      ensure_ascii=False)


# ---------------------------------------------------------------------------
# Pairwise similarity (M2)
# ---------------------------------------------------------------------------

def _field_matches(wa: Dict[str, Any], wb: Dict[str, Any]) -> int:
    return sum(1 for f in WEAKNESS_FIELDS if wa.get(f) == wb.get(f))


def structural_similarity(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    """Matched fields under optimal weakness-sequence alignment, plus the
    failure multiset, normalized by the maximum possible matches."""
    ca, cb = canonical_chain(a), canonical_chain(b)
    wa, wb = ca["weaknesses"], cb["weaknesses"]
    n, m = len(wa), len(wb)
    F = len(WEAKNESS_FIELDS)
    # dp[i][j] = maximum matched fields aligning wa[:i] with wb[:j]
    dp = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            dp[i][j] = max(dp[i - 1][j], dp[i][j - 1],
                           dp[i - 1][j - 1] + _field_matches(wa[i - 1],
                                                             wb[j - 1]))
    matched = dp[n][m]
    fa, fb = Counter(ca["failures"]), Counter(cb["failures"])
    matched += sum((fa & fb).values())
    denom = F * max(n, m) + max(sum(fa.values()), sum(fb.values()))
    return 1.0 if denom == 0 else matched / denom


# ---------------------------------------------------------------------------
# Per-axis extraction (M3)
# ---------------------------------------------------------------------------

def axis_values(chain: Dict[str, Any]) -> Dict[str, Any]:
    c = canonical_chain(chain)
    ws = c["weaknesses"]
    root = ws[0] if ws else {}
    sink = ws[-1] if ws else {}
    return {
        "chain_length": len(ws),
        "failure_set": tuple(c["failures"]),
        "root_class": root.get("class"), "root_cause": root.get("cause"),
        "root_operation": root.get("operation"),
        "root_consequence": root.get("consequence"),
        "sink_class": sink.get("class"), "sink_cause": sink.get("cause"),
        "sink_operation": sink.get("operation"),
        "sink_consequence": sink.get("consequence"),
    }


AXES = ("chain_length", "failure_set",
        "root_class", "root_cause", "root_operation", "root_consequence",
        "sink_class", "sink_cause", "sink_operation", "sink_consequence")


# ---------------------------------------------------------------------------
# Statistics helpers
# ---------------------------------------------------------------------------

def wilson_interval(successes: int, trials: int,
                    z: float = 1.959964) -> Tuple[float, float]:
    if trials == 0:
        return (0.0, 1.0)
    p = successes / trials
    denom = 1 + z * z / trials
    center = (p + z * z / (2 * trials)) / denom
    half = z * math.sqrt(p * (1 - p) / trials
                         + z * z / (4 * trials * trials)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def normalized_entropy(counts: List[int]) -> float:
    k = sum(counts)
    if k <= 1:
        return 0.0
    h = -sum((c / k) * math.log2(c / k) for c in counts if c)
    return max(0.0, h / math.log2(k))


# ---------------------------------------------------------------------------
# Group metrics
# ---------------------------------------------------------------------------

def group_metrics(chains: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Metrics for one slot-matrix group (list of chain dicts). None if
    fewer than 2 chains (no pair to compare)."""
    k = len(chains)
    if k < 2:
        return None
    keys = [canonical_key(c) for c in chains]
    pairs = list(combinations(range(k), 2))
    exact = [1 if keys[i] == keys[j] else 0 for i, j in pairs]
    sims = [structural_similarity(chains[i], chains[j]) for i, j in pairs]
    axes = [axis_values(c) for c in chains]
    per_axis = {}
    for ax in AXES:
        agree = [1 if axes[i][ax] == axes[j][ax] else 0 for i, j in pairs]
        per_axis[ax] = sum(agree) / len(agree)
    counts = sorted(Counter(keys).values(), reverse=True)
    lo, hi = wilson_interval(sum(exact), len(exact))
    return {
        "k_chains": k, "n_pairs": len(pairs),
        "exact_determinism_D": sum(exact) / len(exact),
        "exact_D_wilson95": [round(lo, 4), round(hi, 4)],
        "structural_similarity_S": sum(sims) / len(sims),
        "per_axis_agreement": per_axis,
        "n_variants": len(counts),
        "modal_share": counts[0] / k,
        "normalized_entropy": normalized_entropy(counts),
    }


# ---------------------------------------------------------------------------
# File and batch level
# ---------------------------------------------------------------------------

def file_metrics(chains_file, max_rounds: Optional[int] = None) -> Dict[str, Any]:
    """Metrics for one cumulative chains file. `max_rounds` keeps only the
    first R stored chains per group side (entries are append-ordered, so the
    first R are the earliest rounds)."""
    p = Path(chains_file)
    data = json.loads(p.read_text(encoding="utf-8"))
    groups_out = []
    for g in data:
        entries = g.get("chains", []) or []
        for is_mock in (False, True):
            sel = [e["chain"] for e in entries
                   if bool(e.get("run", {}).get("mock")) == is_mock]
            if max_rounds is not None and max_rounds > 0:
                sel = sel[:max_rounds]
            m = group_metrics(sel)
            row = {
                "cve": g.get("cve"), "matrix_key": g.get("matrix_key"),
                "mock": is_mock, "k_chains": len(sel),
                "metrics": m,
            }
            if sel:
                groups_out.append(row)
    return {"file": p.name, "groups": groups_out}


def batch_metrics(chains_dir, cves: Optional[List[str]] = None,
                  include_mock: bool = True,
                  max_rounds: Optional[int] = None) -> Dict[str, Any]:
    d = Path(chains_dir)
    files = sorted(d.glob("cve-*-chains.json"))
    if cves:
        # A slots-path file is cve-<id>-chains.json and an evidence-path file
        # is cve-<id>-evidence-chains.json; strip the optional -evidence
        # suffix so --cve filtering works on both chain directories.
        wanted = {c.lower() for c in cves}
        def _stem(name: str) -> str:
            stem = name[: -len("-chains.json")]
            if stem.endswith("-evidence"):
                stem = stem[: -len("-evidence")]
            return stem
        files = [f for f in files if _stem(f.name) in wanted]
    per_file = [file_metrics(f, max_rounds=max_rounds) for f in files]
    rows = []
    for fm in per_file:
        for g in fm["groups"]:
            if g["metrics"] is None:
                continue
            if g["mock"] and not include_mock:
                continue
            rows.append({"cve": g["cve"], "matrix_key": g["matrix_key"],
                         "mock": g["mock"], **g["metrics"]})
    def dist(vals):
        if not vals:
            return None
        s = sorted(vals)
        n = len(s)
        med = s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2
        return {"n_groups": n, "mean": sum(s) / n, "median": med,
                "min": s[0], "max": s[-1]}
    summary = {
        "exact_determinism_D": dist([r["exact_determinism_D"] for r in rows]),
        "structural_similarity_S": dist(
            [r["structural_similarity_S"] for r in rows]),
        "per_axis_agreement_mean": {
            ax: (sum(r["per_axis_agreement"][ax] for r in rows) / len(rows))
            for ax in AXES} if rows else None,
        "fully_deterministic_groups":
            sum(1 for r in rows if r["exact_determinism_D"] == 1.0),
    }
    return {"chains_dir": str(d), "n_files": len(files),
            "max_rounds": max_rounds,
            "n_scored_groups": len(rows), "summary": summary,
            "groups": rows, "per_file": per_file}


def write_outputs(result: Dict[str, Any], out_json=None, out_csv=None):
    if out_json:
        Path(out_json).write_text(
            json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False),
            encoding="utf-8")
    if out_csv:
        with open(out_csv, "w", newline="", encoding="utf-8") as fh:
            cols = ["cve", "matrix_key", "mock", "k_chains", "n_pairs",
                    "exact_determinism_D", "structural_similarity_S",
                    "n_variants", "modal_share", "normalized_entropy",
                    *[f"axis_{a}" for a in AXES]]
            w = csv.writer(fh)
            w.writerow(cols)
            for r in result["groups"]:
                w.writerow([r["cve"], r["matrix_key"], int(r["mock"]),
                            r["k_chains"], r["n_pairs"],
                            f"{r['exact_determinism_D']:.6f}",
                            f"{r['structural_similarity_S']:.6f}",
                            r["n_variants"], f"{r['modal_share']:.6f}",
                            f"{r['normalized_entropy']:.6f}",
                            *[f"{r['per_axis_agreement'][a]:.6f}"
                              for a in AXES]])


# ===========================================================================
# Fill-level determinism (the BF-specification determinism of the filled
# 22-slot forms). Added per the fill-determinism feature: given k independent
# fills of the same CVE's empty form, how identical are the filled matrices,
# slot by slot and as a whole, and which slots' disagreement co-occurs with
# chain divergence?
#
#   F1  Whole-matrix agreement F   mean over C(k,2) fill pairs of the
#                                  indicator [matrix(a) == matrix(b)] over
#                                  the fillable axes, with a Wilson 95%
#                                  interval (descriptive; pairs share runs).
#   F2  Per-slot agreement         the same pairwise indicator restricted to
#                                  one slot; the cross-CVE mean per slot is
#                                  the slot's stability, and its complement
#                                  is the slot's variability ranking.
#   F3  Chance-corrected agreement per slot across the batch: a Fleiss-style
#                                  kappa with observed agreement po = mean
#                                  within-CVE pairwise agreement and expected
#                                  agreement pe = sum of squared pooled value
#                                  proportions; banded per Landis and Koch.
#   F4  Variant profile per slot   distinct values, modal share, normalized
#                                  Shannon entropy across the k fills.
#   I1  Chain-impact association   over fill pairs whose matrices differ and
#                                  whose chains exist: the risk difference
#                                  P(chain differs | slot differs) minus
#                                  P(chain differs | slot agrees). Reported
#                                  with both denominators; associational,
#                                  not causal (slots co-vary).
# ===========================================================================

FILL_AXES = ("C1", "C2", "C3", "C4", "W1", "W5", "W6", "W8", "W9",
             "W10", "W11")

_LANDIS_KOCH = ((0.0, "slight"), (0.21, "fair"), (0.41, "moderate"),
                (0.61, "substantial"), (0.81, "almost perfect"))


def kappa_band(kappa: Optional[float]) -> Optional[str]:
    if kappa is None:
        return None
    if kappa < 0:
        return "poor"
    band = "slight"
    for lo, name in _LANDIS_KOCH:
        if kappa >= lo:
            band = name
    return band


def fill_axis_values(filled_doc: Dict[str, Any]) -> Dict[str, str]:
    """Canonical {slot id -> canonical value string} over the fillable axes.
    A slot still carrying its sTODO_ placeholder compares as that literal
    (an unfilled slot is itself an outcome, never silently dropped)."""
    by_id = {s.get("id"): s.get("value") for s in
             filled_doc.get("slots", []) or []}
    return {ax: json.dumps(by_id.get(ax), sort_keys=True, ensure_ascii=False)
            for ax in FILL_AXES}


def load_fill_groups(fills_dir, cves: Optional[List[str]] = None,
                     max_runs: Optional[int] = None
                     ) -> Dict[str, List[Dict[str, Any]]]:
    """Group filled documents by CVE, sorted by file name (the name carries
    the run timestamp, so sorted order is chronological). `max_runs` keeps
    only the first R runs per CVE."""
    d = Path(fills_dir)
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for p in sorted(d.glob("filled_*.json")):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - unreadable run is skipped
            continue
        cve = str(doc.get("cve") or "")
        if cves and cve not in cves:
            continue
        groups.setdefault(cve, []).append(doc)
    if max_runs is not None and max_runs > 0:
        groups = {c: docs[:max_runs] for c, docs in groups.items()}
    return groups


def fill_group_metrics(docs: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    k = len(docs)
    if k < 2:
        return None
    mats = [fill_axis_values(d) for d in docs]
    whole = [json.dumps(m, sort_keys=True) for m in mats]
    pairs = list(combinations(range(k), 2))
    exact = [1 if whole[i] == whole[j] else 0 for i, j in pairs]
    lo, hi = wilson_interval(sum(exact), len(exact))
    per_slot = {}
    variant_profile = {}
    for ax in FILL_AXES:
        agree = [1 if mats[i][ax] == mats[j][ax] else 0 for i, j in pairs]
        per_slot[ax] = sum(agree) / len(agree)
        counts = sorted(Counter(m[ax] for m in mats).values(), reverse=True)
        variant_profile[ax] = {
            "n_variants": len(counts),
            "modal_share": counts[0] / k,
            "normalized_entropy": round(normalized_entropy(counts), 4),
        }
    return {
        "k_fills": k, "n_pairs": len(pairs),
        "whole_matrix_agreement_F": sum(exact) / len(exact),
        "F_wilson95": [round(lo, 4), round(hi, 4)],
        "per_slot_agreement": per_slot,
        "per_slot_variants": variant_profile,
    }


def fleiss_kappa_per_slot(groups: Dict[str, List[Dict[str, Any]]]
                          ) -> Dict[str, Dict[str, Any]]:
    """F3: per slot, po = mean within-CVE pairwise agreement (CVEs with at
    least 2 fills), pe = sum of squared pooled value proportions over every
    fill of every such CVE. kappa = (po - pe) / (1 - pe); None when pe = 1
    (a single value everywhere leaves chance agreement undefined)."""
    out = {}
    scored = {c: [fill_axis_values(d) for d in docs]
              for c, docs in groups.items() if len(docs) >= 2}
    for ax in FILL_AXES:
        po_terms, pooled = [], Counter()
        for mats in scored.values():
            pairs = list(combinations(range(len(mats)), 2))
            po_terms.append(sum(
                1 for i, j in pairs if mats[i][ax] == mats[j][ax]
            ) / len(pairs))
            pooled.update(m[ax] for m in mats)
        if not po_terms:
            out[ax] = {"kappa": None, "band": None, "po": None, "pe": None}
            continue
        po = sum(po_terms) / len(po_terms)
        n = sum(pooled.values())
        pe = sum((c / n) ** 2 for c in pooled.values())
        kappa = None if pe >= 1.0 else (po - pe) / (1 - pe)
        out[ax] = {"kappa": None if kappa is None else round(kappa, 4),
                   "band": kappa_band(kappa),
                   "po": round(po, 4), "pe": round(pe, 4)}
    return out


def _first_real_chain(chains_file_data, matrix_key: str):
    for g in chains_file_data:
        if g.get("matrix_key") != matrix_key:
            continue
        for e in g.get("chains", []) or []:
            if not e.get("run", {}).get("mock"):
                return e.get("chain")
        for e in g.get("chains", []) or []:
            return e.get("chain")
    return None


def chain_impact(groups: Dict[str, List[Dict[str, Any]]],
                 chains_dir) -> Dict[str, Any]:
    """I1: associational link between per-slot disagreement and chain
    divergence, over fill pairs of the same CVE whose slot-matrices differ
    somewhere and whose chains exist for both matrices."""
    import chain_generation as cg
    d = Path(chains_dir)
    stats = {ax: {"diff": [0, 0], "agree": [0, 0]} for ax in FILL_AXES}
    n_pairs_scored = 0
    for cve, docs in groups.items():
        if len(docs) < 2:
            continue
        cf = d / f"cve-{cve.replace('CVE-', '').lower()}-chains.json"
        if not cf.exists():
            continue
        data = json.loads(cf.read_text(encoding="utf-8"))
        mats = [fill_axis_values(x) for x in docs]
        keys = [cg.matrix_key(cve, cg.slot_matrix(x)) for x in docs]
        for i, j in combinations(range(len(docs)), 2):
            if keys[i] == keys[j]:
                continue  # identical matrices: no slot differs, nothing to attribute
            ca = _first_real_chain(data, keys[i])
            cb = _first_real_chain(data, keys[j])
            if ca is None or cb is None:
                continue
            chain_diff = canonical_key(ca) != canonical_key(cb)
            n_pairs_scored += 1
            for ax in FILL_AXES:
                side = "diff" if mats[i][ax] != mats[j][ax] else "agree"
                stats[ax][side][1] += 1
                if chain_diff:
                    stats[ax][side][0] += 1
    out = {}
    for ax in FILL_AXES:
        (cd, nd), (ca_, na) = stats[ax]["diff"], stats[ax]["agree"]
        p_diff = cd / nd if nd else None
        p_agree = ca_ / na if na else None
        impact = (round(p_diff - p_agree, 4)
                  if p_diff is not None and p_agree is not None else None)
        out[ax] = {"p_chain_diff_given_slot_diff": p_diff,
                   "n_slot_diff_pairs": nd,
                   "p_chain_diff_given_slot_agree": p_agree,
                   "n_slot_agree_pairs": na,
                   "impact_risk_difference": impact}
    return {"n_pairs_scored": n_pairs_scored, "per_slot": out,
            "note": ("associational, not causal: slots co-vary within a "
                     "fill pair, so attribution is shared")}


def fill_batch_metrics(fills_dir, chains_dir=None,
                       cves: Optional[List[str]] = None,
                       max_runs: Optional[int] = None) -> Dict[str, Any]:
    groups = load_fill_groups(fills_dir, cves, max_runs=max_runs)
    rows = []
    for cve in sorted(groups):
        m = fill_group_metrics(groups[cve])
        if m:
            rows.append({"cve": cve, **m})
    per_slot_mean = None
    stability_ranking = None
    if rows:
        per_slot_mean = {
            ax: round(sum(r["per_slot_agreement"][ax] for r in rows)
                      / len(rows), 4)
            for ax in FILL_AXES}
        stability_ranking = sorted(per_slot_mean,
                                   key=lambda a: (-per_slot_mean[a], a))
    result = {
        "fills_dir": str(fills_dir),
        "max_runs": max_runs,
        "n_cves_with_fills": len(groups),
        "n_cves_scored": len(rows),
        "summary": {
            "whole_matrix_agreement_F_mean":
                (round(sum(r["whole_matrix_agreement_F"] for r in rows)
                       / len(rows), 4) if rows else None),
            "per_slot_agreement_mean": per_slot_mean,
            "slot_stability_ranking_most_stable_first": stability_ranking,
            "fleiss_kappa_per_slot": fleiss_kappa_per_slot(groups),
        },
        "groups": rows,
    }
    if chains_dir:
        result["chain_impact"] = chain_impact(groups, chains_dir)
    return result


def write_fill_outputs(result: Dict[str, Any], out_json=None, out_csv=None):
    if out_json:
        Path(out_json).write_text(
            json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False),
            encoding="utf-8")
    if out_csv:
        with open(out_csv, "w", newline="", encoding="utf-8") as fh:
            cols = ["cve", "k_fills", "n_pairs", "whole_matrix_agreement_F",
                    *[f"slot_{a}" for a in FILL_AXES]]
            w = csv.writer(fh)
            w.writerow(cols)
            for r in result["groups"]:
                w.writerow([r["cve"], r["k_fills"], r["n_pairs"],
                            f"{r['whole_matrix_agreement_F']:.6f}",
                            *[f"{r['per_slot_agreement'][a]:.6f}"
                              for a in FILL_AXES]])


# ===========================================================================
# Cross-path similarity: the pinned slots-based chain versus the pinned
# evidence-based chain, per CVE. Two independent methods produce the same
# target (the BF chain); their agreement is convergent validity. If the 22
# dimensions truly determine the chain, the dimension-mediated chain should
# closely match the direct evidence chain. The criterion is the structural
# similarity S already defined here, decomposed by chain axis so the reader
# sees where the two paths agree (typically the sink) and where they diverge
# (typically the root and the chain length).
# ===========================================================================

def cross_path_similarity(chain_slots: Dict[str, Any],
                          chain_evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Compare one pinned slots-based chain with one pinned evidence-based
    chain: exact match, structural similarity S, and per-axis agreement."""
    exact = canonical_key(chain_slots) == canonical_key(chain_evidence)
    s = structural_similarity(chain_slots, chain_evidence)
    a_s, a_e = axis_values(chain_slots), axis_values(chain_evidence)
    per_axis = {ax: (a_s[ax] == a_e[ax]) for ax in AXES}
    return {"exact_match": exact,
            "structural_similarity_S": round(s, 4),
            "per_axis_agreement": per_axis}


def cross_path_batch(pairs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate cross-path similarity over CVEs. `pairs` is a list of
    {cve, chain_slots, chain_evidence}. Returns per-CVE rows and the batch
    summary (mean S with a Wilson-style descriptive interval on the
    exact-match rate, and per-axis agreement rates)."""
    rows = []
    for p in pairs:
        cs, ce = p.get("chain_slots"), p.get("chain_evidence")
        if cs is None or ce is None:
            continue
        r = cross_path_similarity(cs, ce)
        r["cve"] = p.get("cve")
        rows.append(r)
    n = len(rows)
    summary = {"n_cves": n}
    if n:
        exact_n = sum(1 for r in rows if r["exact_match"])
        lo, hi = wilson_interval(exact_n, n)
        summary.update({
            "mean_structural_similarity_S":
                round(sum(r["structural_similarity_S"] for r in rows) / n, 4),
            "exact_match_rate": round(exact_n / n, 4),
            "exact_match_wilson95": [round(lo, 4), round(hi, 4)],
            "per_axis_agreement_rate": {
                ax: round(sum(1 for r in rows
                              if r["per_axis_agreement"][ax]) / n, 4)
                for ax in AXES},
        })
    return {"summary": summary, "rows": rows}


def write_cross_outputs(result: Dict[str, Any], out_json=None, out_csv=None):
    if out_json:
        Path(out_json).write_text(
            json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False),
            encoding="utf-8")
    if out_csv:
        with open(out_csv, "w", newline="", encoding="utf-8") as fh:
            cols = ["cve", "exact_match", "structural_similarity_S",
                    *[f"axis_{a}" for a in AXES]]
            w = csv.writer(fh)
            w.writerow(cols)
            for r in result["rows"]:
                w.writerow([r["cve"], int(r["exact_match"]),
                            f"{r['structural_similarity_S']:.6f}",
                            *[int(r["per_axis_agreement"][a]) for a in AXES]])
