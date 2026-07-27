#!/usr/bin/env python3
"""Generate BF chains directly from evidence, repeatably, from the terminal.

Usage:
    python run_evidence_chain.py [--all-generated | --cve CVE ... | --from-draw N]
        [--rounds R] [--limit N] [--mock]
        [--corpus-dir DIR] [--slots-dir DIR] [--evidence-chains-dir DIR]

For each target CVE, generate a BF chain from the CVE's evidence (record plus
the fetched advisory and fix code when enabled), R independent rounds, storing
every run in the cumulative evidence-chains file so chain-determinism and
pinning apply. Paths are given as arguments, not environment variables.
"""

import argparse
import json
import sys
import signal
if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
import time
from datetime import datetime, timezone

import cli_common
import config
import evidence_chain as ec
import slot_generation as sg


def _targets(args):
    if args.cve:
        return [sg.normalize_cve_id(c) for c in args.cve]
    if args.from_draw:
        return [sg.normalize_cve_id(r["cve_id"])
                for r in sg.load_draw_list()[:args.from_draw]]
    return sorted(sg.load_index().get("generated", {}).keys())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--all-generated", action="store_true")
    g.add_argument("--cve", action="append", default=None)
    g.add_argument("--from-draw", type=int, default=None)
    ap.add_argument("--rounds", type=int, default=1,
                    help="independent generations per CVE (>=2 for determinism)")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--mock", action="store_true")
    cli_common.add_topup_args(ap)
    cli_common.add_path_args(ap, ["corpus_dir", "slots_dir",
                                  "evidence_chains_dir"])
    cli_common.add_debug_args(ap)
    args = ap.parse_args()
    cli_common.apply_path_overrides(args)
    log, _logp = cli_common.setup_logging(args, getattr(config, "EVIDENCE_CHAINS_OUTPUT_DIR", "."))
    if args.rounds <= 0:
        print("--rounds must be positive", file=sys.stderr)
        return 2

    targets = _targets(args)
    if args.limit:
        targets = targets[:args.limit]
    if not targets:
        print("no target CVEs", file=sys.stderr)
        return 2

    rounds_by_cve = {c: args.rounds for c in targets}
    if args.top_up:
        rows = [(c, ec.count_chains(c, include_mock=True),
                 cli_common.topup_todo(
                     ec.count_chains(c, include_mock=True), args.rounds))
                for c in targets]
        cli_common.print_plan(rows, "CVE", args.rounds)
        rounds_by_cve = {c: todo for c, _, todo in rows}
        if args.plan:
            return 0

    if not args.mock:
        log.info("generating evidence chains for %d CVEs x %d rounds | "
                 "model=%s endpoint=%s", len(targets), args.rounds,
                 getattr(config, "LLM_MODEL", "?"),
                 getattr(config, "LLM_BASE_URL", "?"))
    logf = ec.output_dir() / "evidence_chain_log.jsonl"
    ok = fail = 0
    with open(logf, "a", encoding="utf-8") as lf:
        for cve in targets:
            n_rounds = rounds_by_cve.get(cve, args.rounds)
            for r in range(1, n_rounds + 1):
                t0 = time.time()
                rec = {"cve": cve, "round": r,
                       "started_at": datetime.now(timezone.utc).isoformat()}
                try:
                    out = ec.generate_and_append(cve, mock=args.mock)
                    rec.update(status="ok", **out,
                               seconds=round(time.time() - t0, 3))
                    ok += 1
                    print(f"{cve} round {r}: ok ({out['chains_in_group']} "
                          f"chains){' [MOCK]' if args.mock else ''}")
                except ec.EvidenceChainError as exc:
                    rec.update(status="error", error=str(exc),
                               seconds=round(time.time() - t0, 3))
                    fail += 1
                    print(f"{cve} round {r}: ERROR {exc}", file=sys.stderr)
                    log.debug("evidence chain %s round %s failed", cve, r,
                              exc_info=True)
                lf.write(json.dumps(rec, sort_keys=True) + "\n")
    print(f"evidence-chain complete: {ok} ok, {fail} failed over "
          f"{len(targets)} CVEs x {args.rounds} rounds; log at {logf}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
