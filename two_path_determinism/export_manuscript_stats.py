#!/usr/bin/env python3
"""Emit every published statistic from one scoped metric run.

Reads the four metric outputs of a results directory (fill determinism,
slots-path chain determinism, evidence-path chain determinism, cross-path
similarity) and writes one JSON plus one human-readable report listing each
number with the manuscript element it belongs to. Nothing is computed twice
and nothing is invented: every value is read from the metric JSON produced
by the pipeline, so the report and the artifacts cannot diverge.

The report also emits the data rows for the two determinism figures (the
per-slot bar values and the per-group scatter coordinates), so a figure is
updated from the run rather than by hand.

Usage:
    python export_manuscript_stats.py --results-dir results/exp_100x3 \\
        --out-json results/exp_100x3/manuscript_stats.json \\
        --out-report results/exp_100x3/manuscript_stats.txt
"""

import argparse
import json
import sys
from pathlib import Path

FILL_AXES = ("C1", "C2", "C3", "C4", "W1", "W5", "W6", "W8", "W9",
             "W10", "W11")


def _load(p):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"WARNING: cannot read {p}: {exc}", file=sys.stderr)
        return None


def _dist(d):
    if not d:
        return None
    return {k: d.get(k) for k in ("n_groups", "mean", "median", "min", "max")}


def collect(res: Path) -> dict:
    fill = _load(res / "fill_determinism.json")
    slots = _load(res / "chain_determinism_slots.json")
    evid = _load(res / "chain_determinism_evidence.json")
    cross = _load(res / "cross_similarity.json")

    out = {"results_dir": str(res), "scope": {}, "fill": {}, "slots_path": {},
           "evidence_path": {}, "cross_path": {}, "figure_data": {}}

    if fill:
        s = fill["summary"]
        rows = fill["groups"]
        out["scope"]["fill_max_runs"] = fill.get("max_runs")
        out["fill"] = {
            "n_cves_with_fills": fill["n_cves_with_fills"],
            "n_cves_scored": fill["n_cves_scored"],
            "k_fills_values": sorted({r["k_fills"] for r in rows}),
            "total_fill_rounds": sum(r["k_fills"] for r in rows),
            "total_within_cve_pairs": sum(r["n_pairs"] for r in rows),
            "whole_matrix_agreement_F_mean":
                s["whole_matrix_agreement_F_mean"],
            "per_slot_agreement_mean": s["per_slot_agreement_mean"],
            "fleiss_kappa_per_slot": s["fleiss_kappa_per_slot"],
            "slot_stability_ranking": s[
                "slot_stability_ranking_most_stable_first"],
            "slots_at_perfect_agreement": [
                ax for ax in FILL_AXES
                if s["per_slot_agreement_mean"].get(ax) == 1.0],
        }
        if "chain_impact" in fill:
            ci = fill["chain_impact"]
            out["fill"]["chain_impact_pairs_scored"] = ci["n_pairs_scored"]
            out["fill"]["chain_impact_risk_differences"] = {
                ax: row["impact_risk_difference"]
                for ax, row in ci["per_slot"].items()}
        out["figure_data"]["fig_fill_determinism_bars"] = [
            {"slot": ax,
             "agreement": s["per_slot_agreement_mean"].get(ax),
             "kappa": s["fleiss_kappa_per_slot"].get(ax, {}).get("kappa"),
             "band": s["fleiss_kappa_per_slot"].get(ax, {}).get("band")}
            for ax in FILL_AXES]

    for key, batch in (("slots_path", slots), ("evidence_path", evid)):
        if not batch:
            continue
        s = batch["summary"]
        rows = batch["groups"]
        out["scope"][f"{key}_max_rounds"] = batch.get("max_rounds")
        out[key] = {
            "n_files": batch["n_files"],
            "n_scored_groups": batch["n_scored_groups"],
            "n_cves": len({r["cve"] for r in rows}),
            "k_chains_values": sorted({r["k_chains"] for r in rows}),
            "total_chains": sum(r["k_chains"] for r in rows),
            "total_pairs": sum(r["n_pairs"] for r in rows),
            "exact_determinism_D": _dist(s["exact_determinism_D"]),
            "structural_similarity_S": _dist(s["structural_similarity_S"]),
            "fully_deterministic_groups": s["fully_deterministic_groups"],
            "per_axis_agreement_mean": s["per_axis_agreement_mean"],
            "non_deterministic_groups": [
                {"cve": r["cve"], "k": r["k_chains"],
                 "variants": r["n_variants"],
                 "D": round(r["exact_determinism_D"], 4),
                 "wilson95": r["exact_D_wilson95"],
                 "S": round(r["structural_similarity_S"], 4)}
                for r in rows if r["exact_determinism_D"] < 1.0],
        }
        out["figure_data"][f"fig_chain_determinism_{key}_points"] = [
            {"cve": r["cve"], "D": round(r["exact_determinism_D"], 4),
             "S": round(r["structural_similarity_S"], 4),
             "k": r["k_chains"]} for r in rows]

    if cross:
        out["cross_path"] = dict(cross["summary"])
        out["cross_path"]["n_exact_matches"] = sum(
            1 for r in cross["rows"] if r["exact_match"])
        svals = sorted(r["structural_similarity_S"] for r in cross["rows"])
        if svals:
            n = len(svals)
            out["cross_path"]["S_median"] = (
                svals[n // 2] if n % 2 else (svals[n // 2 - 1]
                                             + svals[n // 2]) / 2)
            out["cross_path"]["S_min"] = svals[0]
            out["cross_path"]["S_max"] = svals[-1]
    return out


REPORT_MAP = [
    ("evaluation.tex, paragraph 'Fill-level determinism'; "
     "table_determinism_summary.tex row 'Fill agreement F'",
     ["fill.n_cves_scored", "fill.total_fill_rounds",
      "fill.total_within_cve_pairs", "fill.whole_matrix_agreement_F_mean",
      "fill.slots_at_perfect_agreement", "fill.chain_impact_pairs_scored"]),
    ("fig_fill_determinism.tex bar values and kappa column",
     ["fill.per_slot_agreement_mean", "fill.fleiss_kappa_per_slot"]),
    ("evaluation.tex, paragraph 'Chain-level determinism on both paths' "
     "(dimension path); table_determinism_summary.tex rows 'Dimension-path'",
     ["slots_path.n_cves", "slots_path.n_scored_groups",
      "slots_path.total_chains", "slots_path.total_pairs",
      "slots_path.exact_determinism_D", "slots_path.structural_similarity_S",
      "slots_path.fully_deterministic_groups",
      "slots_path.per_axis_agreement_mean"]),
    ("evaluation.tex, paragraph 'Chain-level determinism on both paths' "
     "(evidence path); table_determinism_summary.tex rows 'Evidence-path'; "
     "table_chain_determinism.tex per-CVE rows",
     ["evidence_path.n_cves", "evidence_path.n_scored_groups",
      "evidence_path.total_chains", "evidence_path.total_pairs",
      "evidence_path.exact_determinism_D",
      "evidence_path.structural_similarity_S",
      "evidence_path.fully_deterministic_groups",
      "evidence_path.per_axis_agreement_mean"]),
    ("evaluation.tex, paragraph 'Cross-path similarity'; "
     "table_determinism_summary.tex rows 'Cross-path'; "
     "abstract.tex and conclusion.tex cross-path sentences",
     ["cross_path.n_cves", "cross_path.n_exact_matches",
      "cross_path.exact_match_rate", "cross_path.exact_match_wilson95",
      "cross_path.mean_structural_similarity_S",
      "cross_path.per_axis_agreement_rate"]),
    ("evaluation.tex, paragraph 'CVE selection' (executed subset sizes); "
     "threats_to_validity.tex external-validity paragraph 4",
     ["fill.n_cves_scored", "slots_path.n_cves", "evidence_path.n_cves",
      "cross_path.n_cves"]),
]


def _get(d, dotted):
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return "(absent)"
        cur = cur[part]
    return cur


def render_report(stats: dict) -> str:
    lines = ["MANUSCRIPT STATISTICS EXPORT",
             "=" * 60,
             f"results dir : {stats['results_dir']}",
             f"scope       : {json.dumps(stats['scope'], sort_keys=True)}",
             ""]
    for target, keys in REPORT_MAP:
        lines.append(f"--- {target}")
        for k in keys:
            v = _get(stats, k)
            if isinstance(v, (dict, list)):
                v = json.dumps(v, sort_keys=True)
            lines.append(f"    {k:52} = {v}")
        lines.append("")
    nd_s = stats.get("slots_path", {}).get("non_deterministic_groups", [])
    nd_e = stats.get("evidence_path", {}).get("non_deterministic_groups", [])
    lines.append(f"--- non-deterministic groups (dimension path): {len(nd_s)}")
    for r in nd_s:
        lines.append(f"    {r['cve']:20} k={r['k']} var={r['variants']} "
                     f"D={r['D']} S={r['S']}")
    lines.append("")
    lines.append(f"--- non-deterministic groups (evidence path): {len(nd_e)}")
    for r in nd_e:
        lines.append(f"    {r['cve']:20} k={r['k']} var={r['variants']} "
                     f"D={r['D']} S={r['S']}")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", default="results")
    ap.add_argument("--out-json", default=None)
    ap.add_argument("--out-report", default=None)
    args = ap.parse_args(argv)

    res = Path(args.results_dir)
    if not res.exists():
        print(f"results directory {res} does not exist", file=sys.stderr)
        return 2
    stats = collect(res)
    report = render_report(stats)

    if args.out_json:
        Path(args.out_json).write_text(
            json.dumps(stats, indent=2, sort_keys=True, ensure_ascii=False),
            encoding="utf-8")
        print(f"JSON written: {args.out_json}")
    if args.out_report:
        Path(args.out_report).write_text(report, encoding="utf-8")
        print(f"report written: {args.out_report}")
    if not (args.out_json or args.out_report):
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
