#!/usr/bin/env python3
"""Batch BF-chain generation from candidate-slots documents.

Usage:
    python run_chain_generation.py <slot-doc.json | directory | glob> ...
        [--repeat N] [--mock] [--no-verify] [--temperature T]

Each named candidate-slots document is sent to the configured vLLM model
--repeat times (default 1); every resulting chain is appended to the CVE's
cumulative chains file chains_out/cve-xxxx-yyyy-chains.json, grouped by
slot-matrix (see chain_generation.py). One audit line per run is appended to
chains_out/generation_log.jsonl.

--mock replaces the model call with a deterministic stand-in for pipeline
validation; mock chains are flagged and never pooled with real chains by the
identicality analysis.
"""

import argparse

import cli_common
import config
import glob as globmod
import json
import sys
import signal
if hasattr(signal, "SIGPIPE"):  # pipe-friendly CLI output; absent on Windows
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
import time
from datetime import datetime, timezone
from pathlib import Path

import chain_generation as cg


def expand_inputs(args_paths):
    files = []
    for a in args_paths:
        p = Path(a)
        if p.is_dir():
            # empty forms (candidate_slots_*) and filled forms (filled_*); the
            # latter condition the chain on the model's slot answers
            files += sorted(p.glob("candidate_slots_CVE-*.json"))
            files += sorted(p.glob("filled_CVE-*.json"))
        elif any(ch in a for ch in "*?["):
            files += [Path(x) for x in sorted(globmod.glob(a))]
        elif p.exists():
            files.append(p)
        else:
            print(f"WARNING: {a} not found, skipped", file=sys.stderr)
    return files


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("paths", nargs="+",
                    help="slot documents, directories, or globs")
    ap.add_argument("--repeat", type=int, default=1,
                    help="generations per document (default 1)")
    ap.add_argument("--mock", action="store_true",
                    help="deterministic stand-in instead of the model")
    ap.add_argument("--no-verify", action="store_true",
                    help="skip the SP 800-231 verifier pass")
    ap.add_argument("--temperature", type=float, default=None,
                    help="override CHAIN_GEN_TEMPERATURE for this batch")
    ap.add_argument("--from-draw", type=int, default=None,
                    help="keep only documents whose CVE is among the first "
                         "N draw-list CVEs")
    cli_common.add_path_args(ap, ['chains_dir'])
    cli_common.add_topup_args(ap)
    cli_common.add_debug_args(ap)
    args = ap.parse_args()
    cli_common.apply_path_overrides(args)
    log, _logp = cli_common.setup_logging(args, getattr(config, "CHAINS_OUTPUT_DIR", "."))
    if args.repeat <= 0:
        print("--repeat must be positive", file=sys.stderr)
        return 2

    files = expand_inputs(args.paths)
    if args.from_draw:
        import re as _re
        scope = set(cli_common.draw_scope(args.from_draw) or [])
        def _file_cve(p):
            m = _re.search(r"(CVE-\d{4}-\d{4,7})", p.name.upper())
            return m.group(1) if m else None
        files = [f for f in files if _file_cve(f) in scope]
    if not files:
        print("no slot documents to process", file=sys.stderr)
        return 2

    # top-up: the target is R chains per unique slot-matrix; generate the
    # shortfall from one representative file per matrix, so several filled
    # forms sharing a matrix do not each generate a full R.
    repeat_by_file = {str(f): args.repeat for f in files}
    if args.top_up:
        by_matrix = {}   # matrix_key -> representative file
        rows = []
        for f in files:
            try:
                doc = cg.load_slot_doc(f)
            except cg.ChainGenError as exc:
                print(f"WARNING: {f} skipped ({exc})", file=sys.stderr)
                repeat_by_file[str(f)] = 0
                continue
            key = cg.matrix_key(doc.get("cve"), cg.slot_matrix(doc))
            if key in by_matrix:
                repeat_by_file[str(f)] = 0   # another file covers this matrix
                continue
            by_matrix[key] = f
            existing = cg.count_chains_for_doc(doc, include_mock=True)
            todo = cli_common.topup_todo(existing, args.repeat)
            repeat_by_file[str(f)] = todo
            rows.append((f"{doc.get('cve')} {key[:12]}", existing, todo))
        cli_common.print_plan(rows, "slot-matrix", args.repeat)
        if args.plan:
            return 0

    if not args.mock:
        log.info("generating chains for %d files x %d repeats | model=%s "
                 "endpoint=%s", len(files), args.repeat,
                 getattr(config, "LLM_MODEL", "?"),
                 getattr(config, "LLM_BASE_URL", "?"))
    log_path = cg.chains_dir() / "generation_log.jsonl"
    ok = fail = 0
    with open(log_path, "a", encoding="utf-8") as logf:
        for f in files:
            n_repeat = repeat_by_file.get(str(f), args.repeat)
            for r in range(1, n_repeat + 1):
                t0 = time.time()
                rec = {"slot_doc": str(f), "attempt": r,
                       "started_at": datetime.now(timezone.utc).isoformat()}
                try:
                    out = cg.generate_and_append(
                        f, mock=args.mock, verify=not args.no_verify,
                        temperature=args.temperature)
                    rec.update(status="ok", **out,
                               seconds=round(time.time() - t0, 3))
                    ok += 1
                    print(f"{f.name} run {r}: ok -> {out['cve']} "
                          f"group {out['matrix_key'][:12]}... "
                          f"({out['chains_in_group']} chains)"
                          f"{' [MOCK]' if out['mock'] else ''}")
                except cg.ChainGenError as exc:
                    rec.update(status="error", error=str(exc),
                               seconds=round(time.time() - t0, 3))
                    fail += 1
                    print(f"{f.name} run {r}: ERROR {exc}", file=sys.stderr)
                    log.debug("chain %s run %s failed", f.name, r,
                              exc_info=True)
                logf.write(json.dumps(rec, sort_keys=True) + "\n")
    print(f"batch complete: {ok} ok, {fail} failed; log at {log_path}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
