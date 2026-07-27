#!/usr/bin/env python3
"""Reconcile the slot and fill stores with their tracking indexes.

Usage:
    python run_reconcile.py [--check] [--purge] [--delete]
        [--slots-dir DIR] [--fills-dir DIR]

The files on disk are the source of truth. The command rebuilds each index
from the valid files, reports every divergence (index entries whose file was
deleted, files the index never recorded), and lists files that fail their
prerequisites. With --purge, invalid files are moved to a _purged quarantine
folder (or removed outright with --delete). --check reports only and changes
nothing. Reconciliation never creates or modifies a data document.
"""

import argparse
import json
import sys
import signal
if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)

import cli_common
import config
import reconcile as rc


def _print_report(name: str, rep: dict) -> None:
    print(f"\n[{name}] {rep['store']}")
    print(f"  valid files: {rep['files_valid']}  "
          f"invalid files: {rep['files_invalid']}")
    print(f"  index: {rep['index_entries_before']} -> "
          f"{rep['index_entries_after']} entries "
          f"(+{len(rep['index_added'])} added, "
          f"-{len(rep['index_removed'])} removed"
          f"{'' if rep['applied'] else '; NOT applied, check mode'})")
    for cve in rep["index_removed"]:
        print(f"    removed from index (file missing): {cve}")
    for cve in rep["index_added"]:
        print(f"    added to index (file present, was untracked): {cve}")
    for item in rep["invalid"]:
        print(f"    invalid: {item['file']} -> {item['action']}")
        for prob in item["problems"]:
            print(f"      - {prob}")


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true",
                    help="report only; do not rewrite indexes or move files")
    ap.add_argument("--purge", action="store_true",
                    help="move files that fail their prerequisites to a "
                         "_purged quarantine folder")
    ap.add_argument("--delete", action="store_true",
                    help="with --purge, delete invalid files instead of "
                         "quarantining them")
    cli_common.add_path_args(ap, ["slots_dir", "fills_dir"])
    cli_common.add_debug_args(ap)
    args = ap.parse_args()
    cli_common.apply_path_overrides(args)
    cli_common.setup_logging(args, getattr(config, "SLOTS_OUTPUT_DIR", "."))

    result = rc.reconcile_all(apply=not args.check, purge=args.purge,
                              delete=args.delete)
    _print_report("slots", result["slots"])
    _print_report("fills", result["fills"])

    n_invalid = (result["slots"]["files_invalid"]
                 + result["fills"]["files_invalid"])
    drift = (len(result["slots"]["index_added"])
             + len(result["slots"]["index_removed"])
             + len(result["fills"]["index_added"])
             + len(result["fills"]["index_removed"]))
    print(f"\nreconcile complete: {drift} index change(s), "
          f"{n_invalid} invalid file(s)"
          f"{' (check mode, nothing changed)' if args.check else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
