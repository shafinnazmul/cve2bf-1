#!/usr/bin/env python3
"""Step 8: live baseline. Calls the deployed model across a fixed CVE set and
records the conform rate and the rejection reasons. This is a measurement, not
a tuning loop: run it once, read the number, then decide on prompt changes
separately. Do not adjust the prompt mid-measurement.

Usage:
    python run_baseline.py                          # all catalogue CVEs
    python run_baseline.py CVE-2014-0160 CVE-...     # an explicit subset

Environment (see app.py): LLM_BASE_URL, LLM_MODEL, LLM_TIMEOUT, LLM_MAX_TOKENS,
LLM_EXEMPLARS, CATALOGUE_PATH. Requires the model endpoint to be reachable from
wherever this runs.
"""
import collections
import json
import sys
from pathlib import Path

import app
import config


def _tuples(chain):
    """Ordered (class, cause, operation, consequence) per weakness."""
    return [(w.get("class"), w.get("cause"), w.get("operation"),
             w.get("consequence")) for w in (chain.get("weaknesses") or [])]


def _classes(chain):
    return [w.get("class") for w in (chain.get("weaknesses") or [])]


def reference_for(cve):
    """The chain to score against: the NIST-verified graph chain when present,
    else the catalogue chain (which may be provisional). Returns (chain, source)
    or (None, None) when no reference exists."""
    try:
        c = app.chain_for(cve)
        if c and c.get("weaknesses"):
            return c, "graph"
    except Exception:
        pass
    rec = app.CATALOGUE.get(cve)
    if rec:
        return app.flatten_catalogue_chain(rec), "catalogue"
    return None, None


def main(argv):
    app._load_store()
    app._load_catalogue()
    # Run size: an explicit CVE list wins; a single integer argument caps the
    # catalogue run for this invocation; otherwise config.BASELINE_MAX_CVES
    # caps it (0 = all catalogue CVEs).
    args = argv[1:]
    max_cves = int(getattr(config, "BASELINE_MAX_CVES", 0) or 0)
    if len(args) == 1 and args[0].isdigit():
        max_cves, args = int(args[0]), []
    cves = args or sorted(app.CATALOGUE)
    if not args and max_cves > 0:
        cves = cves[:max_cves]
        print(f"(capped to the first {max_cves} catalogue CVEs; "
              f"set BASELINE_MAX_CVES=0 for all)")
    if not cves:
        print("no CVEs to run (empty catalogue and no arguments given)")
        return 1

    # The exemplar(s) for each target are chosen per-call and always exclude
    # the target itself, so no CVE ever sees its own answer. For a strictly
    # held-out baseline you may also drop a fixed exemplar pool from `cves`.
    n = len(cves)
    accepted = 0
    reasons = collections.Counter()
    rows = []

    def _diff_lines(gen: dict, key: dict) -> list:
        """Value-level differences between the generated chain and the
        reference key, for the console and baseline_results.json only
        (never sent back to the model; the feedback gate stays
        locations-only)."""
        out_l = []
        gw = gen.get("weaknesses") or []
        rw = key.get("weaknesses") or []
        if len(gw) != len(rw):
            out_l.append(f"length: model {len(gw)} weaknesses vs key {len(rw)}")
        for j in range(min(len(gw), len(rw))):
            for axis in ("class", "cause", "operation", "consequence"):
                av = str(gw[j].get(axis) or "").strip()
                bv = str(rw[j].get(axis) or "").strip()
                if av != bv:
                    out_l.append(f"step {j + 1} {axis}: "
                                 f"model '{av}' vs key '{bv}'")
            if bool(gw[j].get("is_final")) != bool(rw[j].get("is_final")):
                out_l.append(f"step {j + 1} is_final: model "
                             f"{bool(gw[j].get('is_final'))} vs key "
                             f"{bool(rw[j].get('is_final'))}")
        gfl = sorted(str(f.get("class") or "")
                     for f in gen.get("failures") or [])
        rfl = sorted(str(f.get("class") or "")
                     for f in key.get("failures") or [])
        if gfl != rfl:
            out_l.append(f"failures: model {gfl} vs key {rfl}")
        return out_l

    # Fidelity tracking. A chain can be ACCEPTED (legal and well-formed) yet not
    # match the NIST-verified chain. Conform rate measures legality; these two
    # counters measure agreement with the published key, which is the metric
    # that actually scores model quality.
    n_ref = 0
    exact_matches = 0      # full (class, cause, operation, consequence) sequence
    class_matches = 0      # class sequence only (a looser, coarser agreement)

    for i, cve in enumerate(cves, start=1):
        print("." * 72)   # separate each CVE's block of output
        out = app.generate_for(cve)
        ok = bool(out.get("accepted"))
        accepted += ok
        reject_key = None
        if not ok:
            if out.get("error_reason"):
                reject_key = out["error_reason"]
            else:
                errs = [v["message"] for v in out.get("verify_violations", [])
                        if v.get("severity") == "error"]
                reject_key = (errs[0] if errs else "shacl_or_other")[:60]
            reasons[reject_key] += 1

        row = {"cve": cve, "accepted": ok,
               "order": out.get("chain_order"),
               "reason": out.get("error_reason"),
               "code_with_bug": bool(out.get("evidence_code_with_bug")),
               "code_fixed": bool(out.get("evidence_code_fixed")),
               "reject_key": reject_key}

        ref, ref_src = reference_for(cve)
        if ref is not None:
            n_ref += 1
            exact = _tuples(out) == _tuples(ref)
            cls = _classes(out) == _classes(ref)
            exact_matches += exact
            class_matches += cls
            row.update({"ref_source": ref_src, "exact_match": exact,
                        "class_match": cls,
                        "model_order": " -> ".join(_classes(out)),
                        "ref_order": " -> ".join(_classes(ref))})

        rows.append(row)
        tag = "ACCEPT" if ok else "reject"
        fid = ""
        if "exact_match" in row:
            fid = "  MATCH" if row["exact_match"] else (
                "  class-only" if row["class_match"] else "  DIFFERS from key")
        print(f"[{i}/{n}] {cve}: {tag}  {out.get('chain_order')}{fid}")
        if "exact_match" in row and not row["exact_match"]:
            diffs = _diff_lines(out, ref)
            row["diffs"] = diffs
            for d in diffs:
                print(f"      {d}")

    rate = accepted / n
    print(f"\nBASELINE: {accepted}/{n} accepted (conform rate {rate:.3f})")
    if n_ref:
        print(f"FIDELITY vs verified key (where available, {n_ref} CVE(s)): "
              f"exact {exact_matches}/{n_ref} "
              f"({exact_matches / n_ref:.3f}), "
              f"class-sequence {class_matches}/{n_ref} "
              f"({class_matches / n_ref:.3f})")
    if reasons:
        print("rejection reasons (most common first):")
        for reason, count in reasons.most_common():
            print(f"  {count:3d}  {reason}")

    def _fmt(cves):
        head = ", ".join(cves[:8])
        return head + (f", (+{len(cves) - 8} more)" if len(cves) > 8 else "")

    def _group_summary(sub):
        """The full baseline summary recomputed over a subset of rows: the
        member list, acceptance, fidelity vs the key, and rejection reasons."""
        gn = len(sub)
        if not gn:
            print("  (empty)")
            return
        print(f"  members ({gn}): {_fmt([r['cve'] for r in sub])}")
        acc = sum(1 for r in sub if r["accepted"])
        print(f"  BASELINE: {acc}/{gn} accepted (conform rate {acc / gn:.3f})")
        ref_rows = [r for r in sub if "exact_match" in r]
        if ref_rows:
            ex = sum(1 for r in ref_rows if r["exact_match"])
            cl = sum(1 for r in ref_rows if r["class_match"])
            print(f"  FIDELITY vs verified key (where available, "
                  f"{len(ref_rows)} CVE(s)): exact {ex}/{len(ref_rows)} "
                  f"({ex / len(ref_rows):.3f}), class-sequence "
                  f"{cl}/{len(ref_rows)} ({cl / len(ref_rows):.3f})")
        gr = collections.Counter(r["reject_key"] for r in sub if r.get("reject_key"))
        if gr:
            print("  rejection reasons (most common first):")
            for reason, count in gr.most_common():
                print(f"    {count:3d}  {reason}")

    for flag, name in (("code_with_bug", "code-with-bug (patch_diff)"),
                       ("code_fixed",
                        "code-with-bug-fixed (patch_diff or source_file)")):
        for present, word in ((True, "present"), (False, "absent")):
            sub = [r for r in rows if bool(r.get(flag)) == present]
            print(f"\nGROUPED by {name} = {word}:")
            _group_summary(sub)

    results_dir = Path(config.RESULTS_DIR)
    results_dir.mkdir(parents=True, exist_ok=True)
    out_path = results_dir / "baseline_results.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump({"n": n, "accepted": accepted, "conform_rate": rate,
                   "code_with_bug_present":
                       sum(1 for r in rows if r.get("code_with_bug")),
                   "code_fixed_present":
                       sum(1 for r in rows if r.get("code_fixed")),
                   "n_ref": n_ref, "exact_matches": exact_matches,
                   "class_matches": class_matches,
                   "exact_match_rate": (exact_matches / n_ref) if n_ref else None,
                   "class_match_rate": (class_matches / n_ref) if n_ref else None,
                   "reasons": dict(reasons), "rows": rows}, fh, indent=2)
    print(f"\nwrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
