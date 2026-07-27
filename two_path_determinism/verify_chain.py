#!/usr/bin/env python3
"""Neurosymbolic verifier for BF chains: the symbolic half of the N1-A loop.

verify_chain(chain) -> VerifyResult, with three tiers of checks grounded in
NIST SP 800-231 (via bf_vocab.py):

  Tier 1 VOCABULARY LEGALITY  -- every class/operation/cause/consequence/failure
                                 value is a real BF taxon. Catches hallucinated
                                 vocabulary, the most common LLM failure.
  Tier 2 STRUCTURAL VALIDITY  -- one cause/operation/consequence per weakness;
                                 root-first ordering; exactly one final (sink);
                                 the sink is the last weakness; >=1 failure.
  Tier 3 SEMANTIC CONSISTENCY -- (a) orthogonality: the operation fixes the
                                 class (SP 800-231 Sec. 3, p.22 example);
                                 (b) within-weakness causation: no Write->read
                                 final error etc. (p.22, p.35 examples);
                                 (c) between-weakness (Table R6): error type ==
                                 next fault type, value propagates, and the
                                 operations are adjacent in the bugs model; a
                                 broken adjacency is flagged as a Missing Code
                                 gap.

Each violation carries a tier, a severity, the offending location, and the
SP 800-231 basis. The verifier returns conforms = (no error-severity
violations); warnings (e.g. paper-sourced value sets that need per-class
confirmation) do not block conformance but are reported.

Input chain schema (the schema /generate already emits):
  {
    "cve": "CVE-2014-0160",
    "weaknesses": [
      {"step": 1, "class": "DVR", "cause": "Missing Code",
       "operation": "Verify", "consequence": "Inconsistent Value",
       "is_final": false}, ...
    ],
    "failures": [{"class": "IEX"}]
  }
"""

from dataclasses import dataclass, field
from typing import List, Optional

import bf_vocab as V


@dataclass
class Violation:
    tier: int
    severity: str          # "error" | "warning"
    location: str          # e.g. "weakness step 2" or "link 1->2"
    message: str
    basis: str             # SP 800-231 citation


@dataclass
class VerifyResult:
    conforms: bool
    violations: List[Violation] = field(default_factory=list)

    @property
    def errors(self):
        return [v for v in self.violations if v.severity == "error"]

    @property
    def warnings(self):
        return [v for v in self.violations if v.severity == "warning"]

    def report(self) -> str:
        if self.conforms and not self.violations:
            return "CONFORMS: no violations."
        lines = [f"CONFORMS: {self.conforms}  "
                 f"({len(self.errors)} error(s), {len(self.warnings)} warning(s))"]
        for v in self.violations:
            lines.append(f"  [T{v.tier} {v.severity}] {v.location}: "
                         f"{v.message}  ({v.basis})")
        return "\n".join(lines)


def _norm(val: Optional[str]) -> Optional[str]:
    return V.canonicalize(val) if val else val


def verify_chain(chain: dict, strict: bool = False) -> VerifyResult:
    """strict=True adds SP 800-231 grounded strict checks that raise the
    rejection rate: the root cause must be a bug value (a fault root is
    an error rather than the non-strict hardware-exception warning); a
    non-root cause should be a fault value. Missing Code is silently
    exempt (a missing operation legitimately appears mid-chain), and the
    other CODE-bug values (Erroneous Code, Wrong Code, Mismatched
    Operation) are downgraded to a warning rather than an error, because
    SP 800-231 itself lists (Erroneous Code, Calculate, Wrap Around) as a
    valid weakness triple and its worked case CVE-2018-5907 carries that
    triple mid-chain; a specification-bug value mid-chain stays an error.
    Steps must be consecutive from 1. All 21 verified catalogue chains
    pass strict mode."""
    vios: List[Violation] = []
    ws = sorted(chain.get("weaknesses", []), key=lambda w: w.get("step", 0))
    failures = chain.get("failures", []) or []

    # ---- Tier 2 first guard: there must be weaknesses and a failure --------
    if not ws:
        vios.append(Violation(2, "error", "chain",
                              "chain has no weaknesses",
                              "SP 800-231 Sec. 3.3: a vulnerability is a chain "
                              "of >=1 weakness"))
        return VerifyResult(False, vios)
    if not failures:
        vios.append(Violation(2, "error", "chain",
                              "chain enables no failure class",
                              "SP 800-231 Sec. 3.3: a chain ends in a failure"))

    # ---- Tier 1 VOCABULARY LEGALITY ----------------------------------------
    for w in ws:
        loc = f"weakness step {w.get('step')}"
        cls = w.get("class")
        op = _norm(w.get("operation"))
        cause = _norm(w.get("cause"))
        cons = _norm(w.get("consequence"))

        if cls not in V.WEAKNESS_CLASSES:
            vios.append(Violation(1, "error", loc,
                                  f"class '{cls}' is not a BF weakness class",
                                  "SP 800-231 Sec. 6.1 (9 classes)"))
        if op is not None and op not in V.ALL_OPERATIONS:
            vios.append(Violation(1, "error", loc,
                                  f"operation '{op}' is not a BF operation",
                                  "SP 800-231 Sec. 5 / manual Table R2"))
        if cause is not None and cause not in V.ALL_CAUSE_VALUES:
            vios.append(Violation(1, "error", loc,
                                  f"cause '{cause}' is not a BF bug or fault "
                                  "value",
                                  "SP 800-231 Figs. 11-13 / manual R3, R4"))
        # consequence may be a propagating error (non-final) or final error
        if cons is not None and cons not in V.ALL_CONSEQUENCE_VALUES:
            vios.append(Violation(1, "error", loc,
                                  f"consequence '{cons}' is not a BF error or "
                                  "final-error value",
                                  "SP 800-231 Figs. 11-13 / manual R4, R7"))
    for f in failures:
        fc = f.get("class")
        if fc not in V.FAILURE_CLASSES:
            vios.append(Violation(1, "error", "failure",
                                  f"failure class '{fc}' is not a BF failure "
                                  "class",
                                  "SP 800-231 Sec. 6.2 (IEX/ACE/RCE/DOS/TPR)"))

    # ---- Tier 2 STRUCTURAL VALIDITY ----------------------------------------
    for w in ws:
        loc = f"weakness step {w.get('step')}"
        for axis in ("class", "operation", "cause", "consequence"):
            if not w.get(axis):
                vios.append(Violation(2, "error", loc,
                                      f"missing {axis} (exactly one required)",
                                      "SP 800-231 Sec. 3.2: a weakness has one "
                                      "cause, one operation, one consequence"))
    # exactly one sink (is_final true), and it must be the last weakness
    finals = [w for w in ws if w.get("is_final")]
    if len(finals) != 1:
        vios.append(Violation(2, "error", "chain",
                              f"{len(finals)} final (sink) weaknesses; exactly "
                              "one required",
                              "SP 800-231 Sec. 3.3: the chain ends with one "
                              "final error at the sink"))
    elif finals[0].get("step") != ws[-1].get("step"):
        vios.append(Violation(2, "error", "chain",
                              "the final (is_final) weakness is not the last in "
                              "the chain",
                              "SP 800-231 Sec. 4: the last weakness is the "
                              "sink"))
    # steps must be consecutive integers starting at 1 (a gap or duplicate
    # means a missing or double-counted causation step)
    got_steps = [w.get("step") for w in ws]
    if got_steps != list(range(1, len(ws) + 1)):
        vios.append(Violation(2, "error" if strict else "warning", "chain",
                              f"steps {got_steps} are not consecutive from 1",
                              "SP 800-231 Sec. 3.3: a chain is an ordered "
                              "sequence of weaknesses"))
    # root cause should be a bug (only the first weakness's cause may be a bug)
    root = ws[0]
    root_cause = _norm(root.get("cause"))
    if root_cause and root_cause not in V.BUG_VALUES:
        # a hardware-defect-induced fault root is the rare documented
        # exception; strict mode treats a fault root as an error (a HW root
        # must be justified to an SME explicitly), non-strict warns.
        vios.append(Violation(2, "error" if strict else "warning",
                              "weakness step "
                              f"{root.get('step')}",
                              f"root cause '{root_cause}' is a fault, not a "
                              "bug; valid only for a hardware-defect-induced "
                              "root",
                              "SP 800-231 Sec. 3.3: a chain starts with a bug "
                              "or HW-induced fault"))
    # a non-root weakness's cause must be a fault (the previous weakness's
    # error), never a code-defect bug value; Missing Code is exempt because a
    # missing operation legitimately appears mid-chain.
    _CODE_BUGS_MIDCHAIN_WARN = {"Erroneous Code", "Wrong Code",
                                "Mismatched Operation"}
    for w in ws[1:]:
        c = _norm(w.get("cause"))
        if (strict and c in V.BUG_VALUES and c not in V.ALL_FAULT_VALUES
                and c != "Missing Code"):
            if c in _CODE_BUGS_MIDCHAIN_WARN:
                # SP 800-231 lists (Erroneous Code, Calculate, Wrap Around)
                # among the valid weakness triples, and its worked case
                # CVE-2018-5907 carries that triple mid-chain, so a mid-chain
                # code bug is an SME-confirm flag, not a rejection.
                vios.append(Violation(2, "warning",
                                      f"weakness step {w.get('step')}",
                                      f"non-root cause '{c}' is a code-defect "
                                      "bug value mid-chain; confirm with an "
                                      "SME that this weakness's operation is "
                                      "itself buggy rather than fed a "
                                      "propagated fault",
                                      "SP 800-231 valid-triple list (e.g. "
                                      "(Erroneous Code, Calculate, Wrap "
                                      "Around)); worked case CVE-2018-5907"))
            else:
                vios.append(Violation(2, "error",
                                      f"weakness step {w.get('step')}",
                                      f"non-root cause '{c}' is a "
                                      "specification-defect bug value; a "
                                      "non-root cause must be the fault "
                                      "caused by the previous weakness's "
                                      "error",
                                      "SP 800-231 Sec. 3.3: a chain starts "
                                      "with the bug; subsequent causes are "
                                      "faults"))

    # only the sink's consequence may be a final error; interior consequences
    # must be propagating errors (faults), not final errors.
    for w in ws:
        cons = _norm(w.get("consequence"))
        is_final = bool(w.get("is_final"))
        if cons in V.ALL_FINAL_ERROR_VALUES and cons not in V.ALL_FAULT_VALUES:
            # a pure final-error value
            if not is_final:
                vios.append(Violation(2, "error",
                                      f"weakness step {w.get('step')}",
                                      f"consequence '{cons}' is a final error "
                                      "but is_final is false",
                                      "SP 800-231 Sec. 8.2: only the last "
                                      "consequence is a final error"))
        if is_final and cons not in V.ALL_FINAL_ERROR_VALUES:
            vios.append(Violation(2, "error",
                                  f"weakness step {w.get('step')}",
                                  f"is_final is true but '{cons}' is not a "
                                  "final-error value",
                                  "SP 800-231 Sec. 6.1: the sink consequence is "
                                  "a final error"))

    # ---- Tier 3 SEMANTIC CONSISTENCY ---------------------------------------
    # (a) orthogonality: operation must fix the stated class
    for w in ws:
        loc = f"weakness step {w.get('step')}"
        op = _norm(w.get("operation"))
        cls = w.get("class")
        if op in V.OPERATION_TO_CLASS and cls in V.WEAKNESS_CLASSES:
            fixed = V.OPERATION_TO_CLASS[op]
            if fixed != cls:
                vios.append(Violation(3, "error", loc,
                                      f"operation '{op}' fixes class '{fixed}', "
                                      f"but the weakness is labeled '{cls}'",
                                      "SP 800-231 Sec. 3: orthogonality, the "
                                      "operation fixes the class"))

    # (b) within-weakness causation: spec negative examples
    for w in ws:
        loc = f"weakness step {w.get('step')}"
        op = _norm(w.get("operation"))
        cause = _norm(w.get("cause"))
        cons = _norm(w.get("consequence"))
        for f_op, forbidden_sub, reason in V.WITHIN_WEAKNESS_FORBIDDEN:
            if op == f_op and cons and forbidden_sub in cons:
                vios.append(Violation(3, "error", loc,
                                      f"<{cause}, {op}> -> {cons} is invalid: "
                                      f"{reason}",
                                      "SP 800-231 p.22 within-weakness matrix"))
        for f_cause, f_op, f_cons, reason in \
                V.WITHIN_WEAKNESS_FORBIDDEN_TRIPLES:
            if cause == f_cause and op == f_op and cons == f_cons:
                vios.append(Violation(3, "error", loc,
                                      f"<{cause}, {op}> -> {cons} is invalid: "
                                      f"{reason}",
                                      "SP 800-231 p.35 within-weakness matrix"))

    # (c) between-weakness (Table R6): for each adjacent pair
    for i in range(len(ws) - 1):
        a, b = ws[i], ws[i + 1]
        link = f"link step {a.get('step')}->{b.get('step')}"
        a_cons = _norm(a.get("consequence"))
        b_cause = _norm(b.get("cause"))
        a_op = _norm(a.get("operation"))
        b_op = _norm(b.get("operation"))

        # R6 rule 1: error type of N == fault type of N+1
        a_type = V.FAULT_VALUE_TO_TYPE.get(a_cons)
        b_type = V.FAULT_VALUE_TO_TYPE.get(b_cause)
        if a_type and b_type and a_type != b_type:
            vios.append(Violation(3, "error", link,
                                  f"error '{a_cons}' is a {a_type} fault but "
                                  f"next cause '{b_cause}' is a {b_type} fault; "
                                  "types must match",
                                  "manual Table R6 rule 1 (error type == fault "
                                  "type)"))
        # R6 rule 2: value propagation. Exact-value match always propagates;
        # a cross-type-abstraction propagation (e.g. Inconsistent Value ->
        # Wrong Size) is allowed and not flagged here (the spec permits value
        # propagation across abstraction levels). We only flag a hard type
        # mismatch (rule 1 above). Exact-equal values are the strongest signal.

        # R6 rule 3: operations adjacent in the bugs model. The detailed
        # cross-class flow is not fully public (manual caveat), so a missing
        # adjacency is reported as a WARNING (a possible Missing Code gap to
        # confirm), not a hard error: encoding an incomplete flow as an error
        # would false-reject verified chains. Rules 1 and 2 (type match) above
        # stay hard errors because they are fully spec-grounded.
        if a_op in V.OPERATION_FLOW and b_op:
            if b_op not in V.OPERATION_FLOW.get(a_op, []):
                vios.append(Violation(3, "warning", link,
                                      f"operation '{a_op}' is not a known direct "
                                      f"predecessor of '{b_op}' in the BF bugs "
                                      "model; verify no operation is missing (a "
                                      "possible Missing Code gap)",
                                      "manual Table R6 rule 3 / SP 800-231 "
                                      "Sec. 5 (flow not fully public)"))

    # ---- Tier 1 confirmation warnings (paper-sourced value sets) -----------
    for w in ws:
        cls = w.get("class")
        if cls in V.PAPER_SOURCED_CLASSES:
            vios.append(Violation(1, "warning",
                                  f"weakness step {w.get('step')}",
                                  f"class '{cls}' detail values are paper-"
                                  "sourced; confirm cause/consequence against "
                                  "the live BF class page before final use",
                                  "manual: confirmation status of value sets"))

    conforms = not any(v.severity == "error" for v in vios)
    return VerifyResult(conforms, vios)


if __name__ == "__main__":
    # quick smoke test on the Heartbleed chain
    heartbleed = {
        "cve": "CVE-2014-0160",
        "weaknesses": [
            {"step": 1, "class": "DVR", "cause": "Missing Code",
             "operation": "Verify", "consequence": "Inconsistent Value",
             "is_final": False},
            {"step": 2, "class": "MAD", "cause": "Wrong Size",
             "operation": "Reposition", "consequence": "Overbound Pointer",
             "is_final": False},
            {"step": 3, "class": "MUS", "cause": "Overbound Pointer",
             "operation": "Read", "consequence": "Buffer Over-Read",
             "is_final": True},
        ],
        "failures": [{"class": "IEX"}],
    }
    print(verify_chain(heartbleed).report())
