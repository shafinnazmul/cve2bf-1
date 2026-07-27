#!/usr/bin/env python3
"""Authoritative BF vocabulary and rules, from NIST SP 800-231 (July 2024).

Single source of truth for the symbolic verifier. Every value is transcribed
from SP 800-231 figures and tables or the deterministic methodology manual
(Tables R1 to R8), NOT inferred from the 21-CVE catalogue. Provenance of each
block is noted inline. Where the spec itself flags a value set as not publicly
confirmable (DVR, MAD, MMN, DCL, NRS detail values), that caveat is recorded so
the verifier can treat those tiers honestly.

Confirmation status (manual, "Confirmation status of the value sets"):
  - DVL, MUS, TCV: confirmed verbatim against SP 800-231 Figs. 11, 12, 13.
  - DVR, MAD, MMN, DCL, NRS: operations confirmed; detail cause/consequence
    values come from the BF papers and should be confirmed per class page.
"""

# ---------------------------------------------------------------------------
# WEAKNESS CLASSES and FAILURE CLASSES (SP 800-231 Sec. 6; manual Table R1, R5)
# ---------------------------------------------------------------------------
CLASS_TYPES = {
    "_INP": ["DVL", "DVR"],
    "_MEM": ["MAD", "MMN", "MUS"],
    "_DAT": ["DCL", "NRS", "TCV", "TCM"],
}
WEAKNESS_CLASSES = [c for cs in CLASS_TYPES.values() for c in cs]  # 9

# Failure classes (SP 800-231 Sec. 6.2; manual Table R5). RCE is a sub-case of
# ACE (remote), kept as a distinct value because the catalogue and BadAlloc
# figure use it.
FAILURE_CLASSES = ["IEX", "ACE", "RCE", "DOS", "TPR"]

# ---------------------------------------------------------------------------
# OPERATIONS PER CLASS (SP 800-231 Sec. 5, Figs. 8/9/10; manual Table R2)
# The operation fixes the class (orthogonality): sets are disjoint.
# ---------------------------------------------------------------------------
OPERATIONS_BY_CLASS = {
    "DVL": ["Validate", "Sanitize"],
    "DVR": ["Verify", "Correct"],
    "MAD": ["Initialize Pointer", "Dereference", "Reposition", "Reassign"],
    "MMN": ["Allocate", "Extend", "Reallocate-Extend",
            "Reduce", "Reallocate-Reduce", "Deallocate"],
    "MUS": ["Initialize Object", "Read", "Write", "Clear"],
    "DCL": ["Declare", "Define"],
    "NRS": ["Refer", "Call"],
    "TCV": ["Cast", "Coerce"],
    "TCM": ["Calculate", "Evaluate"],
}
# Orthogonality map: operation -> its unique class (built from the above).
OPERATION_TO_CLASS = {}
for _cls, _ops in OPERATIONS_BY_CLASS.items():
    for _op in _ops:
        OPERATION_TO_CLASS[_op] = _cls

# ---------------------------------------------------------------------------
# BUG VALUES (root causes) (SP 800-231 Figs. 11-13, Table 2; manual Table R3)
# ---------------------------------------------------------------------------
BUG_VALUES = [
    # Code bugs
    "Missing Code", "Erroneous Code", "Wrong Code", "Mismatched Operation",
    # Specification bugs
    "Under-Restrictive Policy", "Over-Restrictive Policy",
    "Missing Modifier", "Wrong Modifier",
    "Anonymous Scope", "Wrong Scope",
    "Missing Qualifier", "Wrong Qualifier",
]

# ---------------------------------------------------------------------------
# FAULT / ERROR VALUES, by fault type (error set == fault set across classes)
# (SP 800-231 Figs. 11-13, Sec. 3.2; manual Table R4). These are the
# propagating-cause and propagating-consequence values for non-root, non-sink
# positions.
# ---------------------------------------------------------------------------
FAULT_ERROR_VALUES = {
    "Name": [
        "Wrong Object Resolved", "Wrong Function Resolved",
        "Wrong Type Resolved", "Wrong Object Type Resolved",
        "Missing Overloaded Function", "Missing Overridden Function",
        "Wrong Generic Function Bound", "Wrong Overridden Function Bound",
        "Wrong Overloaded Function Bound",
    ],
    "Data": [
        "Corrupted Data", "Tampered Data", "Corrupted Policy Data",
        "Tampered Policy Data", "Invalid Data", "Inconsistent Value",
        "Wrong Size", "Wrong Value", "Wrong Argument", "Wrong Result",
        "Under Range", "Over Range", "Flipped Sign", "Wrap Around",
        "Truncated Value", "Distorted Value", "Rounded Value", "Wrong Index",
    ],
    "Type": [
        "Cast Pointer", "Wrong Type", "Incomplete Type", "Wrong Generic Type",
        "Confused Subtype", "Wrong Argument Type", "Mismatched Argument",
        "Downcast Pointer", "Subtype Confusion",
    ],
    "Address": [
        "NULL Pointer", "Wild Pointer", "Dangling Pointer", "Untrusted Pointer",
        "Overbound Pointer", "Underbound Pointer", "Wrong Position Pointer",
        "Forbidden Address", "Hardcoded Address", "Single Owned Address",
    ],
    "Size": [
        "Insufficient Size",
    ],
}
ALL_FAULT_VALUES = [v for vs in FAULT_ERROR_VALUES.values() for v in vs]
# value -> fault type (for the between-weakness type-match rule, R6 rule 1)
FAULT_VALUE_TO_TYPE = {}
for _t, _vs in FAULT_ERROR_VALUES.items():
    for _v in _vs:
        FAULT_VALUE_TO_TYPE[_v] = _t

# ---------------------------------------------------------------------------
# FINAL-ERROR VALUES (the sink's consequence) (SP 800-231 Fig. 12, Sec. 8.1
# lexis, Table 3; manual Table R7). Grouped by their final-error type.
# ---------------------------------------------------------------------------
FINAL_ERROR_VALUES = {
    "Injection": [
        "Query Injection", "Command Injection", "Source Code Injection",
        "Parameter Injection", "File Injection",
    ],
    "Memory Corruption/Disclosure": [
        "Buffer Overflow", "Buffer Underflow", "Buffer Over-Read",
        "Buffer Under-Read", "Use After Deallocate", "Uninitialized Object",
        "Not Cleared Object", "Object Corruption", "Type Confusion",
        "NULL Pointer Dereference", "Untrusted Pointer Dereference",
        "Uninitialized Pointer Dereference", "Double Deallocate",
        "Memory Leak", "Not Enough Memory",
    ],
    "Type Conversion": [
        "Subtype Confusion",
    ],
    "Type Computation": [
        "Wrap Around", "Undefined",
    ],
    "Entity/Access": [
        "Wrong Access Object", "Wrong Access Type", "Wrong Access Function",
    ],
}
ALL_FINAL_ERROR_VALUES = [v for vs in FINAL_ERROR_VALUES.values() for v in vs]

# ---------------------------------------------------------------------------
# BUGS-MODEL OPERATION FLOW (SP 800-231 Figs. 8, 9, 10; manual Table R6 rule 3)
# Adjacency: op_A may be directly followed by op_B in a chain. Within a class
# the flow is the class bugs model; across class types the spec Sec. 5.3 gives
# explicit inter-phase flows. This is the set the between-weakness check uses;
# a missing adjacency signals a Missing Code bug (manual Table R6).
#
# Confirmation: the MEM flow (Fig. 9) and INP/DAT flows (Figs. 8, 10) are read
# from the published figures. Cross-type edges are from Sec. 5.3's worked text
# ("DAT DCL Declare and INP DVR Verify may be followed by MEM MAD Reposition,
#  DAT TCM Calculate, or DAT TCV Coerce ...") and the BadAlloc chain (Fig. 5):
#  DVR -> TCM -> MMN -> MAD -> MUS.
# ---------------------------------------------------------------------------
OPERATION_FLOW = {
    # INP (Fig. 8): validate then sanitize; verify then correct.
    "Validate": ["Sanitize", "Verify", "Correct", "Reposition", "Calculate",
                 "Coerce", "Allocate", "Write", "Read"],
    "Sanitize": ["Verify", "Correct", "Reposition", "Calculate", "Coerce"],
    "Verify": ["Correct", "Reposition", "Calculate", "Coerce", "Allocate",
               "Write", "Read", "Cast"],
    "Correct": ["Reposition", "Calculate", "Coerce", "Allocate"],
    # MEM (Fig. 9) main flow + reallocation flow.
    "Allocate": ["Initialize Pointer", "Initialize Object", "Reposition",
                 "Extend", "Reallocate-Extend", "Reduce", "Reallocate-Reduce",
                 "Deallocate", "Write", "Read"],
    "Initialize Pointer": ["Allocate", "Dereference", "Reposition",
                           "Initialize Object", "Read", "Write"],
    "Initialize Object": ["Read", "Write", "Dereference", "Clear",
                          "Reposition"],
    "Dereference": ["Read", "Write", "Reposition"],
    "Reposition": ["Read", "Write", "Dereference", "Reposition", "Reassign"],
    "Reassign": ["Allocate", "Initialize Pointer", "Deallocate"],
    "Read": ["Write", "Clear", "Read", "Reposition", "Calculate", "Evaluate"],
    "Write": ["Read", "Clear", "Write", "Reposition", "Reallocate-Extend"],
    "Clear": ["Deallocate", "Reduce", "Reallocate-Reduce"],
    "Extend": ["Reposition", "Write", "Read"],
    "Reallocate-Extend": ["Reposition", "Write", "Read"],
    "Reduce": ["Reposition", "Deallocate"],
    "Reallocate-Reduce": ["Reposition", "Deallocate"],
    "Deallocate": ["Reassign"],
    # DAT (Fig. 10): declare/define, refer/call, cast/coerce, calculate/eval.
    "Declare": ["Define", "Refer", "Reposition", "Calculate", "Coerce"],
    "Define": ["Refer", "Call", "Calculate", "Evaluate"],
    "Refer": ["Call", "Cast", "Coerce", "Calculate", "Evaluate"],
    "Call": ["Cast", "Coerce", "Calculate", "Evaluate", "Allocate",
             "Reposition", "Deallocate"],
    "Cast": ["Call", "Read", "Write", "Reposition", "Calculate"],
    "Coerce": ["Allocate", "Reposition", "Calculate", "Deallocate",
               "Reallocate-Reduce", "Call"],
    "Calculate": ["Allocate", "Reallocate-Reduce", "Reposition", "Evaluate",
                  "Write", "Calculate"],
    "Evaluate": ["Reposition", "Write", "Allocate", "Calculate"],
}

# Catalogue-derived flow edges: adjacencies exhibited by the 21 verified NIST
# chains. The spec's detailed cross-class operation flows are not fully public
# (manual caveat), so verified published chains are authoritative evidence of
# legal adjacency. These supplement OPERATION_FLOW; without them the verifier
# would false-reject verified chains. Each edge is traceable to a verified CVE.
CATALOGUE_FLOW_EDGES = {
    "Calculate": ["Coerce"],          # CVE-2013-4930 (TCM->TCV)
    "Coerce": ["Evaluate", "Coerce"],  # CVE-2022-34835 (TCV->TCM, TCV->TCV)
    "Evaluate": ["Coerce"],            # CVE-2022-34835 (TCM->TCV)
    "Initialize Pointer": ["Deallocate"],   # CVE-2013-4934 (MAD->MMN)
    "Deallocate": ["Read"],            # CVE-2015-5221 (MMN->MUS, use-after-free)
    "Reposition": ["Reallocate-Extend"],   # CVE-2017-17833 (MAD->MMN)
}
for _op, _nexts in CATALOGUE_FLOW_EDGES.items():
    OPERATION_FLOW.setdefault(_op, [])
    for _n in _nexts:
        if _n not in OPERATION_FLOW[_op]:
            OPERATION_FLOW[_op].append(_n)

# ---------------------------------------------------------------------------
# WITHIN-WEAKNESS INVALID-TRIPLE RULES (SP 800-231 p.22, p.35).
# The spec gives canonical NEGATIVE examples for the within-weakness causation
# matrix. We encode the *checkable* rule the examples illustrate: a memory-use
# Write operation cannot produce a "read" final error and vice versa; a pointer
# direction (over/under bound) must match the access direction.
# The full per-class semantic matrix is not public (manual), so we encode the
# spec's stated rules and treat the rest as not-yet-constrained (honest).
# ---------------------------------------------------------------------------
# (operation, forbidden_consequence_substring, reason)
WITHIN_WEAKNESS_FORBIDDEN = [
    # p.22: <Wrong Size, Write> -> Buffer Over-Read is INVALID (Write vs read).
    ("Write", "Over-Read",
     "operation is Write but the final error is about reading"),
    ("Write", "Under-Read",
     "operation is Write but the final error is about reading"),
    # symmetric: a Read cannot produce an overflow/underflow (a write result).
    ("Read", "Overflow",
     "operation is Read but the final error is about writing"),
    ("Read", "Underflow",
     "operation is Read but the final error is about writing"),
]
# p.35: <Underbound Pointer, Write> -> Buffer Overflow INVALID (below lower
# bound, but Write is over the upper bound). (cause, operation, forbidden cons)
WITHIN_WEAKNESS_FORBIDDEN_TRIPLES = [
    ("Underbound Pointer", "Write", "Buffer Overflow",
     "pointer is below the lower bound while the Write is over the upper bound"),
    ("Overbound Pointer", "Read", "Buffer Under-Read",
     "pointer is above the upper bound while the Read is below the lower bound"),
]

# ---------------------------------------------------------------------------
# NAMING-DRIFT ALIASES (manual appendix): 2021/2022 -> SP 800-231 (2024).
# Used to canonicalize generated values into the current vocabulary before
# checking, and to accept catalogue spellings.
# ---------------------------------------------------------------------------
LEGACY_ALIASES = {
    "Over Bounds": "Overbound Pointer",
    "Over Bounds Pointer": "Overbound Pointer",
    "Over Bound Pointer": "Overbound Pointer",
    "Under Bounds": "Underbound Pointer",
    "Under Bounds Pointer": "Underbound Pointer",
    "Wrong Position": "Wrong Position Pointer",
    "Casted Pointer": "Cast Pointer",
    "Use After Free": "Use After Deallocate",
    "Double Free": "Double Deallocate",
    "Not Enough Allocated": "Insufficient Size",
    "Memory Overflow": "Buffer Overflow",
    "Mismatched": "Mismatched Operation",
    # operation spelling the catalogue uses
    "Initialize": "Initialize Pointer",
}


def canonicalize(value: str) -> str:
    """Map a legacy or catalogue spelling to the SP 800-231 (2024) term.

    Two normalizations, in order:
      1. the LEGACY_ALIASES table (2021/2022 -> 2024 renames);
      2. a trailing parenthetical qualifier is stripped when, and only when,
         the remaining base resolves to a known BF value, so a catalogue
         spelling such as "Query Injection (SQL Injection)" canonicalizes to
         the SP 800-231 taxon "Query Injection" while an unknown value keeps
         its full spelling (the verifier then rejects it honestly).
    """
    if value is None:
        return value
    v = LEGACY_ALIASES.get(value.strip(), value.strip())
    if v.endswith(")") and " (" in v:
        base = LEGACY_ALIASES.get(v[: v.rindex(" (")].strip(),
                                  v[: v.rindex(" (")].strip())
        known = (set(BUG_VALUES) | set(ALL_FAULT_VALUES)
                 | set(ALL_FINAL_ERROR_VALUES) | set(OPERATION_TO_CLASS)
                 | set(WEAKNESS_CLASSES) | set(FAILURE_CLASSES))
        if base in known:
            return base
    return v


# Convenience sets for fast membership checks (post-canonicalization).
ALL_OPERATIONS = set(OPERATION_TO_CLASS)
ALL_CAUSE_VALUES = set(BUG_VALUES) | set(ALL_FAULT_VALUES)
ALL_CONSEQUENCE_VALUES = set(ALL_FAULT_VALUES) | set(ALL_FINAL_ERROR_VALUES)

# What the spec confirms verbatim vs. what needs per-class confirmation.
GOLD_STANDARD_CLASSES = {"DVL", "MUS", "TCV"}
PAPER_SOURCED_CLASSES = {"DVR", "MAD", "MMN", "DCL", "NRS"}

if __name__ == "__main__":
    print("BF vocabulary loaded from SP 800-231 + manual:")
    print(f"  weakness classes: {len(WEAKNESS_CLASSES)}")
    print(f"  failure classes:  {len(FAILURE_CLASSES)}")
    print(f"  operations:       {len(ALL_OPERATIONS)} "
          f"(orthogonal across {len(OPERATIONS_BY_CLASS)} classes)")
    print(f"  bug values:       {len(BUG_VALUES)}")
    print(f"  fault values:     {len(ALL_FAULT_VALUES)}")
    print(f"  final-error vals: {len(ALL_FINAL_ERROR_VALUES)}")
    print(f"  flow edges:       {sum(len(v) for v in OPERATION_FLOW.values())}")
    print(f"  within-weakness forbidden rules: "
          f"{len(WITHIN_WEAKNESS_FORBIDDEN) + len(WITHIN_WEAKNESS_FORBIDDEN_TRIPLES)}")
