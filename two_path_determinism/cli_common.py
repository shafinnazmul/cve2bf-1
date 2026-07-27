#!/usr/bin/env python3
"""Shared CLI helpers: apply directory overrides from command-line arguments.

The pipeline is driven from the terminal with explicit path arguments rather
than environment variables, so every run is self-describing and reproducible
from its command line alone. Each CLI adds the arguments it needs via
`add_path_args` and calls `apply_path_overrides` once after parsing; an
argument that is given overrides the corresponding config value for that
process, an argument that is omitted leaves the configured default untouched.
"""

import argparse

import config

# argument name -> config attribute it overrides
_PATH_ARGS = {
    "corpus_dir": "SLOTS_CORPUS_DIR",
    "slots_dir": "SLOTS_OUTPUT_DIR",
    "fills_dir": "FILL_OUTPUT_DIR",
    "chains_dir": "CHAINS_OUTPUT_DIR",
    "evidence_chains_dir": "EVIDENCE_CHAINS_OUTPUT_DIR",
}

_HELP = {
    "corpus_dir": "local CVE corpus directory (overrides SLOTS_CORPUS_DIR)",
    "slots_dir": "empty-forms directory (overrides SLOTS_OUTPUT_DIR)",
    "fills_dir": "filled-forms directory (overrides FILL_OUTPUT_DIR)",
    "chains_dir": "slots-chains directory (overrides CHAINS_OUTPUT_DIR)",
    "evidence_chains_dir": "evidence-chains directory "
                           "(overrides EVIDENCE_CHAINS_OUTPUT_DIR)",
}


def add_path_args(ap: argparse.ArgumentParser, which=None) -> None:
    """Add --corpus-dir, --slots-dir, ... to a parser. `which` limits the
    set; None adds all."""
    names = which or list(_PATH_ARGS)
    for name in names:
        ap.add_argument("--" + name.replace("_", "-"),
                        dest=name, default=None, help=_HELP[name])


def apply_path_overrides(args: argparse.Namespace) -> dict:
    """Set config attributes from any path args present. Returns the applied
    overrides for logging."""
    applied = {}
    for name, attr in _PATH_ARGS.items():
        val = getattr(args, name, None)
        if val:
            setattr(config, attr, val)
            applied[attr] = val
    return applied


# ---------------------------------------------------------------------------
# Top-up support: re-run a multi-round command so each unit reaches a target
# count of successful outputs, generating only the shortfall. Idempotent and
# safe to re-run; running several instances may overshoot the target slightly
# (harmless, since determinism and pinning use all runs). A failed attempt is
# never stored, so a stored output is a successful one, and the shortfall is
# target minus the number already stored.
# ---------------------------------------------------------------------------

def add_topup_args(ap) -> None:
    ap.add_argument("--top-up", action="store_true",
                    help="treat the round/repeat count as a per-unit TARGET: "
                         "generate only (target - already-successful) for "
                         "each unit, skipping units already at the target")
    ap.add_argument("--plan", action="store_true",
                    help="with --top-up, only print the shortfall plan "
                         "(which units are below the target and by how much) "
                         "and exit without generating")


def topup_todo(existing: int, target: int) -> int:
    """Rounds still needed for one unit to reach the target."""
    return max(0, int(target) - int(existing))


def print_plan(rows, unit_label: str, target: int) -> int:
    """Print the shortfall plan and return the total rounds to do. `rows` is
    a list of (unit, existing, todo)."""
    below = [r for r in rows if r[2] > 0]
    total = sum(r[2] for r in rows)
    print(f"top-up plan (target {target} per {unit_label}): "
          f"{len(rows)} units, {len(below)} below target, "
          f"{total} rounds to do")
    for unit, existing, todo in rows:
        state = "complete" if todo == 0 else f"needs {todo}"
        print(f"  {unit}: {existing}/{target}  {state}")
    return total


# ---------------------------------------------------------------------------
# Metric scoping: compute the statistical metrics over a fixed experiment
# window (the first N draw-list CVEs, the first R stored rounds per CVE)
# independent of how many forms exist or how many rounds have finished.
# ---------------------------------------------------------------------------

def add_metric_scope_args(ap) -> None:
    ap.add_argument("--metric-cves", type=int, default=None,
                    help="score only the first N CVEs in draw-list order, "
                         "however many forms exist")
    ap.add_argument("--metric-rounds", type=int, default=None,
                    help="score only the first R stored rounds per CVE, "
                         "however many rounds have finished")


def draw_scope(n: int):
    """The first n draw-list CVE ids, in draw order."""
    import slot_generation as sg
    if n is None or n <= 0:
        return None
    return [sg.normalize_cve_id(r["cve_id"])
            for r in sg.load_draw_list()[:n]]


def resolve_metric_cves(args):
    """The CVE restriction for a metric run: an explicit --cve list wins,
    else the first --metric-cves draw-list CVEs, else no restriction."""
    explicit = getattr(args, "cve", None)
    if explicit:
        return explicit
    n = getattr(args, "metric_cves", None)
    return draw_scope(n) if n else None


# ---------------------------------------------------------------------------
# Debug logging: a shared --verbose / --debug for every pipeline command.
#   --verbose (-v): progress detail to the console (stderr)
#   --debug       : full detail (the outbound LLM request, its latency, the
#                   finish reason, token usage, and full tracebacks on error)
#                   to the console and to a timestamped log file
# The log flows from the "cve2bf" logger hierarchy, so the LLM boundary's
# request and response records (logger "cve2bf.llm") appear automatically for
# the commands that call the model.
# ---------------------------------------------------------------------------

def add_debug_args(ap) -> None:
    ap.add_argument("--verbose", "-v", action="store_true",
                    help="progress detail to the console")
    ap.add_argument("--debug", action="store_true",
                    help="full debug detail (the LLM request and response, "
                         "timings, and tracebacks) to the console and a log "
                         "file")
    ap.add_argument("--log-file", default=None,
                    help="path for the debug log file "
                         "(default: a timestamped file in the output dir)")


def setup_logging(args, default_dir: str = ".", name: str = "cve2bf"):
    """Configure the pipeline logger from --verbose/--debug. Returns
    (logger, log_file_path or None)."""
    import logging
    import sys as _sys
    from datetime import datetime, timezone
    from pathlib import Path as _P

    debug = bool(getattr(args, "debug", False))
    verbose = bool(getattr(args, "verbose", False))
    level = logging.DEBUG if debug else (logging.INFO if verbose
                                         else logging.WARNING)
    logger = logging.getLogger(name)
    logger.setLevel(level)
    for h in list(logger.handlers):
        logger.removeHandler(h)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    sh = logging.StreamHandler(_sys.stderr)
    sh.setFormatter(fmt)
    sh.setLevel(level)
    logger.addHandler(sh)

    log_path = None
    if debug or getattr(args, "log_file", None):
        d = _P(default_dir)
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError:
            d = _P(".")
        log_path = (_P(args.log_file) if getattr(args, "log_file", None)
                    else d / (name + "_debug_" +
                              datetime.now(timezone.utc)
                              .strftime("%Y%m%dT%H%M%SZ") + ".log"))
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(fmt)
        fh.setLevel(logging.DEBUG)
        logger.addHandler(fh)
        logger.debug("debug logging to %s", log_path)
    return logger, log_path
