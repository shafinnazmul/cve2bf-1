#!/usr/bin/env python3
"""Compare the two chain paths per CVE: pin one version of each, then measure
their similarity.

Usage:
    python run_cross_similarity.py
        [--fills-dir DIR] [--chains-dir DIR] [--evidence-chains-dir DIR]
        [--slots-chain-source pinned-fill|all-chains]
        [--out-json PATH] [--out-csv PATH] [--pins-out PATH]

For every CVE that has both a slots-based chains file and an evidence-based
chains file, the tool pins one chain per path by the modal-then-medoid rule
(pinning.py) and computes the cross-path similarity (identicality.py): exact
match, structural similarity S, and per-axis agreement. It writes the per-CVE
table, the batch summary, and, optionally, the full pin selections so every
choice is auditable.

Slots-chain source:
  all-chains (default): pin across every real chain in the CVE's slots-based
    chains file, however many filled matrices contributed.
  pinned-fill: first pin one filled form (across the CVE's fill runs), then
    pin among only the chains generated from that pinned matrix. Use this when
    the pipeline pinned a single filled form before generating slots-chains.
Paths are given as arguments, not environment variables.
"""

import argparse
import json
import sys
import signal
if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
from pathlib import Path

import cli_common
import config
import identicality as idn
import pinning


def _cve_from_chain_file(name: str, suffix: str) -> str:
    stem = name[:-len(suffix)] if name.endswith(suffix) else name
    return "CVE-" + stem.upper() if not stem.upper().startswith("CVE-") \
        else stem.upper()


def _load(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--slots-chain-source", default="all-chains",
                    choices=["all-chains", "pinned-fill"])
    ap.add_argument("--out-json", default=None)
    ap.add_argument("--out-csv", default=None)
    ap.add_argument("--pins-out", default=None,
                    help="write the full pin selections as JSON")
    cli_common.add_path_args(ap, ["fills_dir", "chains_dir",
                                  "evidence_chains_dir"])
    cli_common.add_metric_scope_args(ap)
    cli_common.add_debug_args(ap)
    args = ap.parse_args()
    cli_common.apply_path_overrides(args)
    log, _logp = cli_common.setup_logging(args, getattr(config, "CHAINS_OUTPUT_DIR", "."))

    chains_dir = Path(getattr(config, "CHAINS_OUTPUT_DIR", "chains_out"))
    ev_dir = Path(getattr(config, "EVIDENCE_CHAINS_OUTPUT_DIR",
                          "evidence_chains_out"))
    fills_dir = Path(getattr(config, "FILL_OUTPUT_DIR", "slots_filled"))
    if not chains_dir.exists() or not ev_dir.exists():
        print("both a slots-chains dir and an evidence-chains dir are needed",
              file=sys.stderr)
        return 2

    # index evidence-chains files by CVE
    ev_files = {}
    for p in ev_dir.glob("*-evidence-chains.json"):
        ev_files[_cve_from_chain_file(p.name, "-evidence-chains.json")] = p

    scope_cves = cli_common.resolve_metric_cves(args)
    scope_set = ({c.upper() for c in scope_cves} if scope_cves else None)
    max_rounds = args.metric_rounds

    def _cap_rounds(groups):
        """Keep only each group's first R real chains (append order)."""
        if not max_rounds or max_rounds <= 0:
            return groups
        for g in groups or []:
            real = [e for e in g.get("chains", []) or []
                    if not e.get("run", {}).get("mock")]
            g["chains"] = real[:max_rounds]
        return groups

    fill_groups = (idn.load_fill_groups(fills_dir, cves=scope_cves,
                                        max_runs=max_rounds)
                   if args.slots_chain_source == "pinned-fill"
                   and fills_dir.exists() else {})

    pairs, pins = [], []
    for sp in sorted(chains_dir.glob("*-chains.json")):
        if sp.name.endswith("-evidence-chains.json"):
            continue
        cve = _cve_from_chain_file(sp.name, "-chains.json")
        if scope_set is not None and cve not in scope_set:
            continue
        ep = ev_files.get(cve)
        if ep is None:
            continue
        slots_groups, ev_groups = _cap_rounds(_load(sp)), \
            _cap_rounds(_load(ep))
        if not slots_groups or not ev_groups:
            continue

        # pin the slots-based chain
        if args.slots_chain_source == "pinned-fill" and cve in fill_groups:
            fpin = pinning.pin_fill(fill_groups[cve])
            matrix_key = fpin.get("pinned_document", {})
            import chain_generation as cg
            mk = cg.matrix_key(cve, cg.slot_matrix(
                fpin["pinned_document"]))
            entries = [e for g in slots_groups if g.get("matrix_key") == mk
                       for e in g.get("chains", [])
                       if not e.get("run", {}).get("mock")]
            slots_pin = pinning.pin_chain(entries) if entries else None
            if slots_pin:
                slots_pin["via_pinned_fill"] = fpin["chosen_run_id"]
        else:
            slots_pin = pinning.pin_chain_group_file(slots_groups)
        ev_pin = pinning.pin_chain_group_file(ev_groups)
        if slots_pin is None or ev_pin is None:
            continue

        pairs.append({"cve": cve,
                      "chain_slots": slots_pin["pinned_chain"],
                      "chain_evidence": ev_pin["pinned_chain"]})
        pins.append({"cve": cve, "slots_pin": slots_pin, "evidence_pin": ev_pin})

    result = idn.cross_path_batch(pairs)
    idn.write_cross_outputs(result, out_json=args.out_json,
                            out_csv=args.out_csv)
    if args.pins_out:
        Path(args.pins_out).write_text(
            json.dumps(pins, indent=2, sort_keys=True, ensure_ascii=False),
            encoding="utf-8")

    s = result["summary"]
    print(f"CVEs compared: {s['n_cves']}")
    if s["n_cves"]:
        print(f"mean structural similarity S: "
              f"{s['mean_structural_similarity_S']}")
        print(f"exact-match rate: {s['exact_match_rate']} "
              f"(Wilson95 {s['exact_match_wilson95']})")
        print("per-axis agreement rate:")
        for ax, v in s["per_axis_agreement_rate"].items():
            print(f"  {ax}: {v}")
    if args.out_json:
        print(f"JSON written: {args.out_json}")
    if args.pins_out:
        print(f"pins written: {args.pins_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
