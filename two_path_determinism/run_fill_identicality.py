#!/usr/bin/env python3
"""Compute fill-level determinism metrics over stored fill runs.

Usage:
    python run_fill_identicality.py [--fills-dir DIR] [--chains-dir DIR]
        [--cve CVE ...] [--out-json PATH] [--out-csv PATH] [--no-impact]

Scores every CVE with at least 2 fill runs under the fills directory
(optionally restricted to the named CVEs), computing the fill-determinism
metric suite: whole-matrix agreement F with a Wilson 95% interval, per-slot
agreement (whose cross-CVE mean ranks the slots from most to least stable),
a Fleiss-style chance-corrected kappa per slot with its Landis and Koch
band, and the per-slot variant profile (distinct values, modal share,
normalized entropy). When a chains directory is given (the default), the
chain-impact association I1 is added: over fill pairs whose matrices differ
and whose chains exist, the risk difference between the chain-divergence
rate when a slot disagrees and when it agrees. Writes the full result as
JSON and the per-CVE table as CSV; the same JSON is what the fill web
interface renders on its Fill determinism tab.
"""

import argparse
import json
import sys
import signal
if hasattr(signal, "SIGPIPE"):  # pipe-friendly CLI output; absent on Windows
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
from pathlib import Path

import cli_common
import config
import identicality as idn


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fills-dir", default=None,
                    help="directory of filled_*.json "
                         "(default: FILL_OUTPUT_DIR)")
    ap.add_argument("--chains-dir", default=None,
                    help="directory of cve-*-chains.json for the "
                         "chain-impact association "
                         "(default: CHAINS_OUTPUT_DIR)")
    ap.add_argument("--cve", action="append", default=None,
                    help="restrict to this CVE (repeatable)")
    ap.add_argument("--out-json", default=None)
    ap.add_argument("--out-csv", default=None)
    ap.add_argument("--no-impact", action="store_true",
                    help="skip the chain-impact association")
    cli_common.add_metric_scope_args(ap)
    cli_common.add_debug_args(ap)
    args = ap.parse_args()
    log, _logp = cli_common.setup_logging(args, getattr(config, "FILL_OUTPUT_DIR", "."))

    fills = Path(args.fills_dir
                 or getattr(config, "FILL_OUTPUT_DIR", "slots_filled"))
    if not fills.exists():
        print(f"fills directory {fills} does not exist", file=sys.stderr)
        return 2
    chains = None
    if not args.no_impact:
        cd = Path(args.chains_dir
                  or getattr(config, "CHAINS_OUTPUT_DIR", "chains_out"))
        chains = cd if cd.exists() else None
        if chains is None and args.chains_dir:
            print(f"chains directory {cd} does not exist; "
                  "impact skipped", file=sys.stderr)

    scope_cves = cli_common.resolve_metric_cves(args)
    result = idn.fill_batch_metrics(fills, chains_dir=chains,
                                    cves=scope_cves,
                                    max_runs=args.metric_rounds)
    idn.write_fill_outputs(result, out_json=args.out_json,
                           out_csv=args.out_csv)

    s = result["summary"]
    if scope_cves:
        print(f"metric scope: first {len(scope_cves)} CVEs"
              + (f", first {args.metric_rounds} rounds"
                 if args.metric_rounds else ""))
    elif args.metric_rounds:
        print(f"metric scope: first {args.metric_rounds} rounds per CVE")
    print(f"CVEs with fills: {result['n_cves_with_fills']} | "
          f"scored (>=2 fills): {result['n_cves_scored']}")
    if result["n_cves_scored"]:
        print(f"whole-matrix agreement F mean: "
              f"{s['whole_matrix_agreement_F_mean']}")
        print("slot stability, most stable first:",
              ", ".join(s["slot_stability_ranking_most_stable_first"]))
        print("per-slot mean agreement:")
        for ax, v in s["per_slot_agreement_mean"].items():
            kap = s["fleiss_kappa_per_slot"][ax]
            band = f" kappa={kap['kappa']} ({kap['band']})" \
                if kap["kappa"] is not None else " kappa=n/a"
            print(f"  {ax}: {v:.4f}{band}")
    if "chain_impact" in result:
        ci = result["chain_impact"]
        print(f"chain-impact pairs scored: {ci['n_pairs_scored']}")
        for ax, row in ci["per_slot"].items():
            if row["impact_risk_difference"] is not None:
                print(f"  {ax}: impact={row['impact_risk_difference']}")
    if args.out_json:
        print(f"JSON written: {args.out_json}")
    if args.out_csv:
        print(f"CSV written: {args.out_csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
