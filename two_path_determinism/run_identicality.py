#!/usr/bin/env python3
"""Compute chain-identicality metrics over cumulative chains files.

Usage:
    python run_identicality.py [--chains-dir DIR] [--cve CVE ...]
        [--out-json PATH] [--out-csv PATH] [--exclude-mock]

Scores every slot-matrix group with at least 2 chains in every
cve-*-chains.json under the chains directory (optionally restricted to the
named CVEs), computing the metric suite: exact determinism D,
structural similarity S, per-axis agreement, and the variant profile
(distinct variants, modal share, normalized entropy). Writes the full result
as JSON and the per-group table as CSV; the same JSON is what the web
interface renders as graphs.

Mock-generated chains are scored as separate groups and flagged; pass
--exclude-mock to drop them from the batch summary entirely.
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
    ap.add_argument("--chains-dir", default=None,
                    help="directory of cve-*-chains.json "
                         "(default: CHAINS_OUTPUT_DIR)")
    ap.add_argument("--cve", action="append", default=None,
                    help="restrict to this CVE (repeatable)")
    ap.add_argument("--out-json", default=None)
    ap.add_argument("--out-csv", default=None)
    ap.add_argument("--exclude-mock", action="store_true")
    cli_common.add_metric_scope_args(ap)
    cli_common.add_debug_args(ap)
    args = ap.parse_args()
    log, _logp = cli_common.setup_logging(args, getattr(config, "CHAINS_OUTPUT_DIR", "."))

    d = Path(args.chains_dir
             or getattr(config, "CHAINS_OUTPUT_DIR", "chains_out"))
    if not d.exists():
        print(f"chains directory {d} does not exist", file=sys.stderr)
        return 2
    scope_cves = cli_common.resolve_metric_cves(args)
    result = idn.batch_metrics(d, cves=scope_cves,
                               include_mock=not args.exclude_mock,
                               max_rounds=args.metric_rounds)
    idn.write_outputs(result, out_json=args.out_json, out_csv=args.out_csv)

    s = result["summary"]
    if scope_cves:
        print(f"metric scope: first {len(scope_cves)} CVEs"
              + (f", first {args.metric_rounds} rounds"
                 if args.metric_rounds else ""))
    elif args.metric_rounds:
        print(f"metric scope: first {args.metric_rounds} rounds per group")
    print(f"files: {result['n_files']}  scored groups: "
          f"{result['n_scored_groups']}")
    if s["exact_determinism_D"]:
        D = s["exact_determinism_D"]
        S = s["structural_similarity_S"]
        print(f"exact determinism D: mean {D['mean']:.4f} "
              f"median {D['median']:.4f} min {D['min']:.4f} max {D['max']:.4f}")
        print(f"structural similarity S: mean {S['mean']:.4f} "
              f"median {S['median']:.4f}")
        print(f"fully deterministic groups: "
              f"{s['fully_deterministic_groups']}/{result['n_scored_groups']}")
    if args.out_json:
        print(f"json -> {args.out_json}")
    if args.out_csv:
        print(f"csv  -> {args.out_csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
