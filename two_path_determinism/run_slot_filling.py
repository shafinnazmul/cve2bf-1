#!/usr/bin/env python3
"""Batch LLM filling of candidate-slots forms from the terminal.

Usage:
    python run_slot_filling.py [--all-generated | --cve CVE ... | --from-draw N]
        [--rounds R] [--limit N] [--mock]

Fills each target CVE's empty candidate-slots form with the configured model,
storing every fill as its own run (never overwriting), so repeated fills of
the same form accumulate for the fill-determinism measurement. `--rounds R`
performs R independent fills per CVE in one invocation; determinism needs R
of at least 2. The empty form is generated on the fly if absent.

Targets, in priority order:
    --all-generated   every CVE that already has an empty form in
                      SLOTS_OUTPUT_DIR (the default)
    --cve CVE ...     an explicit list (repeatable)
    --from-draw N     the first N CVEs of the preselected draw list

`--mock` uses the deterministic offline stand-in (for a dry run without the
model); mock fills are flagged in their provenance and must not be pooled
with real fills in analysis.
"""

import argparse
import json
import sys
import signal
if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
import time
from datetime import datetime, timezone
from pathlib import Path

import cli_common
import config
import slot_filling as sf
import slot_generation as sg


def _mock_transport(prompt, **kw):
    """A deterministic, schema-shaped stand-in: enough to exercise the
    pipeline offline. Values are placeholders, not a real classification."""
    return {
        "C1": 1, "C2": "single-chain", "C3": "Code Bug", "C4": ["sTODO_FLR"],
        "W1": ["sTODO_OP"], "W5_root": "Code Bug", "W6_root": "Missing Code",
        "W8": ["Data Error"], "W9": ["Invalid Data"], "W10": [], "W11": [],
        "W12": [], "rationale": "mock stand-in fill",
    }


def _targets(args) -> list:
    if args.cve:
        return [sg.normalize_cve_id(c) for c in args.cve]
    if args.from_draw:
        rows = sg.load_draw_list()[:args.from_draw]
        return [sg.normalize_cve_id(r["cve_id"]) for r in rows]
    # default: every generated empty form
    gen = sg.load_index().get("generated", {})
    return sorted(gen.keys())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--all-generated", action="store_true",
                     help="fill every CVE with an empty form (default)")
    grp.add_argument("--cve", action="append", default=None,
                     help="fill this CVE (repeatable)")
    grp.add_argument("--from-draw", type=int, default=None,
                     help="fill the first N draw-list CVEs")
    ap.add_argument("--rounds", type=int, default=1,
                    help="independent fills per CVE (>=2 for determinism)")
    ap.add_argument("--limit", type=int, default=None,
                    help="cap the number of CVEs processed")
    ap.add_argument("--mock", action="store_true",
                    help="deterministic offline stand-in instead of the model")
    cli_common.add_topup_args(ap)
    cli_common.add_path_args(ap, ['corpus_dir', 'slots_dir', 'fills_dir'])
    cli_common.add_debug_args(ap)
    args = ap.parse_args()
    cli_common.apply_path_overrides(args)
    log, _logp = cli_common.setup_logging(args, getattr(config, "FILL_OUTPUT_DIR", "."))
    if args.rounds <= 0:
        print("--rounds must be positive", file=sys.stderr)
        return 2

    targets = _targets(args)
    if args.limit:
        targets = targets[:args.limit]
    if not targets:
        print("no target CVEs (generate empty forms first, or pass --cve)",
              file=sys.stderr)
        return 2
    transport = _mock_transport if args.mock else sf.call_llm
    if not args.mock:
        log.info("filling %d CVEs x %d rounds | model=%s endpoint=%s",
                 len(targets), args.rounds,
                 getattr(config, "LLM_MODEL", "?"),
                 getattr(config, "LLM_BASE_URL", "?"))

    # top-up: R is the per-CVE target; do only the shortfall
    rounds_by_cve = {c: args.rounds for c in targets}
    if args.top_up:
        rows = [(c, sf.count_fills(c),
                 cli_common.topup_todo(sf.count_fills(c), args.rounds))
                for c in targets]
        cli_common.print_plan(rows, "CVE", args.rounds)
        rounds_by_cve = {c: todo for c, _, todo in rows}
        if args.plan:
            return 0

    log_path = sf.fills_dir() / "fill_log.jsonl"
    ok = fail = 0
    with open(log_path, "a", encoding="utf-8") as logf:
        for cve in targets:
            n_rounds = rounds_by_cve.get(cve, args.rounds)
            for r in range(1, n_rounds + 1):
                t0 = time.time()
                rec = {"cve": cve, "round": r,
                       "started_at": datetime.now(timezone.utc).isoformat()}
                try:
                    filled = sf.fill_and_save(cve, transport=transport)
                    fails = sorted(k for k, v in
                                   filled["fill"]["domain_checks"].items()
                                   if v != "pass")
                    rec.update(status="ok", run_id=filled["fill"]["run_id"],
                               domain_check_failures=fails,
                               seconds=round(time.time() - t0, 3))
                    ok += 1
                    print(f"{cve} round {r}: ok -> {filled['fill']['run_id']}"
                          f"{' [MOCK]' if args.mock else ''}"
                          + (f"  checks:{fails}" if fails else ""))
                except (sf.FillError, sg.SlotGenError) as exc:
                    rec.update(status="error", error=str(exc),
                               seconds=round(time.time() - t0, 3))
                    fail += 1
                    print(f"{cve} round {r}: ERROR {exc}", file=sys.stderr)
                    log.debug("fill %s round %s failed", cve, r,
                              exc_info=True)
                logf.write(json.dumps(rec, sort_keys=True) + "\n")
    print(f"fill complete: {ok} ok, {fail} failed over {len(targets)} CVEs "
          f"x {args.rounds} rounds; log at {log_path}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
