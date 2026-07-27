#!/usr/bin/env python3
"""Batch per-CVE candidate-slots generation from the preselected 1000.

Usage:
    python run_slot_generation.py N [--dry-run]

Takes the first N not-yet-generated CVEs in draw-list order (the order of
data/draw_list.csv: stratum, then stratum rank, so batches are
deterministic and resumable) and generates the per-CVE candidate-slots
document for each, persisting to the slots output directory and appending one
line per CVE to batch_log.jsonl for the audit trail.

Environment: SLOTS_CORPUS_DIR points generation at a local pinned corpus for
offline, reproducible runs; unset, records are fetched from the raw GitHub
mirror of CVEProject/cvelistV5.
"""

import argparse

import cli_common
import config
import json
import sys
import signal
if hasattr(signal, "SIGPIPE"):  # pipe-friendly CLI output; absent on Windows
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
import time
from datetime import datetime, timezone

import slot_generation as sg


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("n", type=int, help="how many CVEs to generate")
    ap.add_argument("--dry-run", action="store_true",
                    help="list the CVEs that would be generated, then exit")
    cli_common.add_path_args(ap, ['corpus_dir', 'slots_dir'])
    cli_common.add_debug_args(ap)
    args = ap.parse_args()
    cli_common.apply_path_overrides(args)
    log, _logp = cli_common.setup_logging(args, getattr(config, "SLOTS_OUTPUT_DIR", "."))
    if args.n <= 0:
        print("N must be a positive integer", file=sys.stderr)
        return 2

    draw = sg.load_draw_list()
    done = set(sg.load_index()["generated"])
    todo = [r for r in draw if r["cve_id"] not in done][: args.n]

    print(f"draw list: {len(draw)} CVEs; already generated: {len(done)}; "
          f"this batch: {len(todo)}")
    if args.dry_run:
        for r in todo:
            print(f"  {r['stratum']}#{r['stratum_rank']}  {r['cve_id']}")
        return 0

    log_path = sg.output_dir() / "batch_log.jsonl"
    ok = fail = 0
    with open(log_path, "a", encoding="utf-8") as logf:
        for i, r in enumerate(todo, 1):
            cve = r["cve_id"]
            t0 = time.time()
            entry = {"cve": cve, "stratum": r["stratum"],
                     "stratum_rank": r["stratum_rank"],
                     "started_at": datetime.now(timezone.utc).isoformat()}
            try:
                doc = sg.generate_and_save(cve)
                entry.update(status="ok",
                             content_sha256=doc["content_sha256"],
                             record_sha256=doc["provenance"]["record_sha256"],
                             seconds=round(time.time() - t0, 3))
                ok += 1
                print(f"[{i}/{len(todo)}] {cve}: ok "
                      f"({entry['seconds']}s, {doc['stratum']['stratum']})")
            except sg.SlotGenError as exc:
                entry.update(status="error", error=str(exc),
                             seconds=round(time.time() - t0, 3))
                fail += 1
                print(f"[{i}/{len(todo)}] {cve}: ERROR {exc}", file=sys.stderr)
            logf.write(json.dumps(entry, sort_keys=True) + "\n")

    print(f"batch complete: {ok} ok, {fail} failed; "
          f"log appended to {log_path}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
