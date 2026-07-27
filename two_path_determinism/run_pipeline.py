#!/usr/bin/env python3
"""One-command CVE-to-BF pipeline runner for both chain-generation paths.

Usage:
    python run_pipeline.py --path {dimension|evidence|both} [options]

The runner shells out to the step scripts in the documented order, printing
every command before it runs, so a run is exactly reproducible by copying
the printed commands. It adds no pipeline logic of its own.

Path one (dimension-mediated), in order:
    1. run_slot_generation.py N            (skipped unless --cves N is given)
    2. run_slot_filling.py    --rounds R [--top-up]
    3. run_fill_identicality.py            -> fill_determinism.{json,csv}
    4. run_chain_generation.py <fills-dir> --repeat R [--top-up]
    5. run_identicality.py    <chains-dir> -> chain_determinism_slots.{json,csv}

Path two (evidence-based), in order:
    1. run_slot_generation.py N            (shared with path one; skipped
                                            unless --cves N is given)
    2. run_evidence_chain.py  --rounds R [--top-up]
    3. run_identicality.py    <evidence-chains-dir>
                                           -> chain_determinism_evidence.{json,csv}

With --path both, path one runs first, then path two, then the cross-path
comparison:
    +. run_cross_similarity.py             -> cross_similarity.{json,csv}, pins.json

A reconcile stage runs first (skippable with --no-reconcile): it rebuilds the
slot and fill indexes from the files on disk, so deleted files, restored
files, or a stale index never block or skew the run. The generation steps
regenerate a missing empty form on the fly from the pinned CVE record; no
step ever invents data.

Scoping options:
    --exp-cves N      run the LLM steps and the metrics over the first N
                      draw-list CVEs only (independent of how many forms
                      exist). Metric steps default to the same N CVEs and
                      to --rounds rounds unless overridden below.
    --metric-cves N   compute the metrics over the first N draw-list CVEs
                      only, whatever was generated
    --metric-rounds R compute the metrics over the first R stored rounds
                      per CVE only, whatever has finished

Other options:
    --cves N          also run slot generation for the next N draw-list CVEs
                      (omit to reuse the forms already generated)
    --rounds R        independent LLM rounds per CVE (default 5; >=2 for
                      determinism); also used as --repeat for chain generation
    --top-up          per-CVE top-up: only the rounds still missing are run
    --plan            show the per-CVE top-up plan of every LLM step and run
                      nothing (the deterministic metric steps are skipped too)
    --mock            pass --mock to every LLM step (offline dry run)
    --no-reconcile    skip the reconcile stage
    --purge-invalid   during reconcile, quarantine files that fail their
                      prerequisites (see run_reconcile.py)
    --corpus-dir, --slots-dir, --fills-dir, --chains-dir,
    --evidence-chains-dir
                      directory overrides, forwarded to the steps that accept
                      them (defaults come from the configuration)
    --results-dir D   where the metric outputs are written (default results)
    --verbose, --debug
                      forwarded to every step
    --keep-going      continue with the next step even if one step fails
                      (default: stop at the first failing step)

Examples:
    # full experiment, both paths, 102 fresh CVEs, 5 rounds, resumable
    python run_pipeline.py --path both --cves 102 --rounds 5 --top-up

    # top up the first 100 draw-list CVEs to 3 rounds and compute every
    # metric over exactly those 100 CVEs and their first 3 rounds
    python run_pipeline.py --path both --exp-cves 100 --rounds 3 --top-up

    # recompute the metrics only, over the first 50 CVEs and 2 rounds,
    # without generating anything
    python run_pipeline.py --path both --rounds 2 --top-up --plan \\
        --metric-cves 50 --metric-rounds 2
    python run_fill_identicality.py --metric-cves 50 --metric-rounds 2
    python run_identicality.py --metric-cves 50 --metric-rounds 2
"""

import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def build_steps(args):
    """The ordered command list for the requested path(s)."""

    def fwd_dirs(*names):
        out = []
        pairs = {
            "corpus_dir": "--corpus-dir", "slots_dir": "--slots-dir",
            "fills_dir": "--fills-dir", "chains_dir": "--chains-dir",
            "evidence_chains_dir": "--evidence-chains-dir",
        }
        for n in names:
            v = getattr(args, n)
            if v:
                out += [pairs[n], v]
        return out

    def fwd_debug():
        out = []
        if args.verbose:
            out.append("--verbose")
        if args.debug:
            out.append("--debug")
        return out

    def llm_opts():
        out = ["--rounds", str(args.rounds)]
        if args.top_up:
            out.append("--top-up")
        if args.plan:
            out.append("--plan")
        if args.mock:
            out.append("--mock")
        return out

    def metric_scope():
        out = []
        n = args.metric_cves or args.exp_cves
        r = args.metric_rounds or (args.rounds if args.exp_cves else None)
        if n:
            out += ["--metric-cves", str(n)]
        if r:
            out += ["--metric-rounds", str(r)]
        return out

    res = Path(args.results_dir)
    steps = []

    def add(tag, script, *argv, metric=False):
        steps.append((tag, [sys.executable, str(HERE / script), *argv],
                      metric))

    want_dim = args.path in ("dimension", "both")
    want_ev = args.path in ("evidence", "both")

    # Stage zero: reconcile the stores with their indexes, so a deleted or
    # restored file never blocks the run. Report-only under --plan.
    if not args.no_reconcile:
        add("reconcile stores and indexes",
            "run_reconcile.py",
            *(["--check"] if args.plan else []),
            *(["--purge"] if args.purge_invalid and not args.plan else []),
            *fwd_dirs("slots_dir", "fills_dir"), *fwd_debug())

    # Shared stage: fresh empty forms, only when a batch size was given.
    if args.cves:
        add("slot generation (shared stage one)",
            "run_slot_generation.py", str(args.cves),
            *fwd_dirs("corpus_dir", "slots_dir"), *fwd_debug())

    # target selection for the LLM steps
    scope_sel = (["--from-draw", str(args.exp_cves)] if args.exp_cves
                 else ["--all-generated"])

    if want_dim:
        add("path one: LLM slot filling",
            "run_slot_filling.py", *scope_sel,
            *fwd_dirs("slots_dir", "fills_dir"), *llm_opts(), *fwd_debug())
        add("path one: fill determinism metrics",
            "run_fill_identicality.py",
            *fwd_dirs("fills_dir", "chains_dir"),
            *metric_scope(),
            "--out-json", str(res / "fill_determinism.json"),
            "--out-csv", str(res / "fill_determinism.csv"),
            *fwd_debug(), metric=True)
        chain_target = args.fills_dir or "slots_filled"
        add("path one: chain generation from filled forms",
            "run_chain_generation.py", chain_target,
            *fwd_dirs("chains_dir"),
            "--repeat", str(args.rounds),
            *(["--from-draw", str(args.exp_cves)] if args.exp_cves else []),
            *(["--top-up"] if args.top_up else []),
            *(["--plan"] if args.plan else []),
            *(["--mock"] if args.mock else []),
            *fwd_debug())
        add("path one: chain determinism metrics",
            "run_identicality.py",
            *fwd_dirs("chains_dir"),
            *metric_scope(),
            "--out-json", str(res / "chain_determinism_slots.json"),
            "--out-csv", str(res / "chain_determinism_slots.csv"),
            *fwd_debug(), metric=True)

    if want_ev:
        add("path two: evidence-based chain generation",
            "run_evidence_chain.py", *scope_sel,
            *fwd_dirs("corpus_dir", "slots_dir", "evidence_chains_dir"),
            *llm_opts(), *fwd_debug())
        ev_dir = args.evidence_chains_dir or "evidence_chains_out"
        add("path two: chain determinism metrics",
            "run_identicality.py", "--chains-dir", ev_dir,
            *metric_scope(),
            "--out-json", str(res / "chain_determinism_evidence.json"),
            "--out-csv", str(res / "chain_determinism_evidence.csv"),
            *fwd_debug(), metric=True)

    if want_dim and want_ev:
        add("cross-path comparison",
            "run_cross_similarity.py",
            *fwd_dirs("fills_dir", "chains_dir", "evidence_chains_dir"),
            *metric_scope(),
            "--out-json", str(res / "cross_similarity.json"),
            "--out-csv", str(res / "cross_similarity.csv"),
            "--pins-out", str(res / "pins.json"),
            *fwd_debug(), metric=True)

    return steps


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", choices=["dimension", "evidence", "both"],
                    required=True,
                    help="which chain-generation path to execute")
    ap.add_argument("--cves", type=int, default=None,
                    help="also generate empty forms for the next N draw-list "
                         "CVEs before running the path(s)")
    ap.add_argument("--rounds", type=int, default=5,
                    help="LLM rounds per CVE (and --repeat for chains)")
    ap.add_argument("--exp-cves", type=int, default=None,
                    help="scope the LLM steps and the metrics to the first "
                         "N draw-list CVEs")
    ap.add_argument("--metric-cves", type=int, default=None,
                    help="compute the metrics over the first N draw-list "
                         "CVEs only")
    ap.add_argument("--metric-rounds", type=int, default=None,
                    help="compute the metrics over the first R stored "
                         "rounds per CVE only")
    ap.add_argument("--top-up", action="store_true",
                    help="run only the rounds each CVE is still missing")
    ap.add_argument("--plan", action="store_true",
                    help="print each LLM step's per-CVE plan and run nothing")
    ap.add_argument("--mock", action="store_true",
                    help="offline dry run: pass --mock to every LLM step")
    ap.add_argument("--no-reconcile", action="store_true",
                    help="skip the reconcile stage")
    ap.add_argument("--purge-invalid", action="store_true",
                    help="during reconcile, quarantine files that fail "
                         "their prerequisites")
    ap.add_argument("--corpus-dir")
    ap.add_argument("--slots-dir")
    ap.add_argument("--fills-dir")
    ap.add_argument("--chains-dir")
    ap.add_argument("--evidence-chains-dir")
    ap.add_argument("--results-dir", default="results")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--keep-going", action="store_true",
                    help="continue with later steps after a step fails")
    args = ap.parse_args()

    if args.rounds <= 0:
        print("--rounds must be positive", file=sys.stderr)
        return 2
    for name in ("exp_cves", "metric_cves", "metric_rounds"):
        v = getattr(args, name)
        if v is not None and v <= 0:
            print(f"--{name.replace('_', '-')} must be positive",
                  file=sys.stderr)
            return 2

    Path(args.results_dir).mkdir(parents=True, exist_ok=True)
    steps = build_steps(args)
    failures = 0
    for i, (tag, argv, metric) in enumerate(steps, 1):
        if args.plan and metric:
            print(f"\n[{i}/{len(steps)}] {tag}: skipped under --plan "
                  "(metric step; nothing new to measure)")
            continue
        print(f"\n[{i}/{len(steps)}] {tag}")
        print("  $ " + " ".join(argv[1:] if argv[0] == sys.executable
                                else argv))
        rc = subprocess.call(argv, cwd=str(HERE))
        if rc != 0:
            failures += 1
            print(f"step failed with exit code {rc}: {tag}",
                  file=sys.stderr)
            if not args.keep_going:
                return rc
    print(f"\npipeline complete: {len(steps)} step(s), "
          f"{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
