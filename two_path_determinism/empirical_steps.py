#!/usr/bin/env python3
"""Step-wise backward BF chain derivation engine (the empirical procedure).

This module implements the backward BF-chain derivation algorithm, the
empirical derivation procedure: start at the failure, fill one weakness
triple per link (consequence, class, operation, cause, attributes), and
stop when a cause resolves to a Bug rather than a Fault. Every step is one
of two kinds:

  - deterministic: an exact symbolic lookup against the closed vocabulary
    (bf_vocab). No model is involved and the result is reproducible by
    construction.
  - llm: a semantic inference step. The step presents a closed menu of
    legal values from the vocabulary, the prompt carries the evidence
    bundle, decoding is constrained by a JSON schema over that menu, and
    the temperature is zero. The oracle selects among vocabulary entries;
    it can never introduce a value from outside the closed sets.

The engine is deliberately session-shaped so a user can execute one step
at a time and inspect the audit record after each step, which mirrors the
step numbering of the empirical procedure document
(FAILURE-LOOKUP, CONSEQUENCE-LOOKUP, CLASS-LOOKUP, OPERATION-LOOKUP,
CAUSE-LOOKUP, OP-ATTR-LOOKUP, OPN-ATTR-TYPE-LOOKUP, OPN-ATTR-VAL-LOOKUP,
STOPPING-TEST, CROSSING-NOTE).

Nothing here mutates the v1 model or controller layers; the module is
purely additive and unit-testable without FastAPI (the router in
empirical_api.py is a thin wrapper).
"""
from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any, Dict, List, Optional

import bf_vocab as V
import config
import journey
from llm_client import (LLMError, call_llm, extract_first_json,
                        _render_evidence)

# Evidence keys that can carry code, and therefore can carry a line cursor.
# The oracle names one of these (or "none") as the place it stopped reading.
CODE_EVIDENCE_KEYS = ("patch_diff", "source_file", "issue_report",
                      "advisory_pages", "advisory_text")

# ---------------------------------------------------------------------------
# Closed menus for the attribute lookups (TABLE G and TABLE H of the
# empirical procedure, SP 800-231 operation and operand attributes).
# The value sets below are the ones exercised by the pinned vocabulary
# document and the published chains used in this study. The lists are
# module-level constants so an administrator can extend them from the
# standard's tables without touching the engine; the LLM is always
# constrained to whatever menu is configured here.
# ---------------------------------------------------------------------------
OPERATION_ATTRIBUTES: Dict[str, List[str]] = {
    "Mechanism": [
        "Simple", "Sequential", "Direct", "Pass In", "Pass Out",
        "Operator", "Function", "Recursive",
    ],
    "Source Code": [
        "Codebase", "Third-Party Library", "Standard Library",
        "Compiler/Interpreter",
    ],
    "Execution Space": [
        "Bare-Metal", "Local", "Admin", "Userland", "Kernel",
    ],
}

OPERAND_ATTRIBUTE_TYPES: List[str] = [
    "Name Kind", "Name State", "Data Kind", "Data State",
    "Type Kind", "Address Kind", "Address State", "Size Kind",
]

OPERAND_ATTRIBUTES: Dict[str, List[str]] = {
    "Name Kind": ["Object", "Function", "Data Type", "Namespace"],
    "Name State": ["Resolved", "Bound", "Referenced"],
    "Data Kind": ["Numeric", "Text", "Pointer", "Boolean", "Structured"],
    "Data State": ["Used", "Transferred", "Stored", "In Use"],
    "Type Kind": ["Primitive", "Structure", "Array", "Union", "Pointer Type"],
    "Address Kind": ["Pointer", "Reference", "Index"],
    "Address State": ["Stack", "Heap", "Static", "Register"],
    "Size Kind": ["Actual", "Used", "Declared"],
}

# Final-error category to producing class, per SP 800-231 section 6.1 and
# the procedure's CLASS-LOOKUP steps (a final error pins the sink class).
FINAL_ERROR_CATEGORY_TO_CLASS: Dict[str, str] = {
    "Injection": "DVL",
    "Memory Corruption/Disclosure": "MUS",
    "Type Conversion": "TCV",
    "Type Computation": "TCM",
    "Entity/Access": "NRS",
}

MAX_LAYERS = 9  # nine weakness classes; a legal chain cannot exceed this


# ---------------------------------------------------------------------------
# LLM oracle: one constrained-menu question
# ---------------------------------------------------------------------------
def _menu_schema(menu: List[str], multi: bool = False) -> dict:
    """JSON schema constraining the oracle to the closed menu.

    The schema also requires a stopping point: the evidence key the answer was
    read from, the last line accounted for there, and a short verbatim anchor.
    The engine records it and states it back on the next request, so the model
    knows which region the derivation has already consumed instead of
    re-reading the same code and re-deriving the same weakness (W6).
    """
    if multi:
        value = {"type": "array", "items": {"type": "string", "enum": menu},
                 "minItems": 1}
    else:
        value = {"type": "string", "enum": menu}
    return {
        "type": "object",
        "properties": {
            "value": value,
            "justification": {"type": "string", "maxLength": 600},
            "stopping_point": {
                "type": "object",
                "properties": {
                    "evidence_key": {"type": "string",
                                     "enum": list(CODE_EVIDENCE_KEYS) + ["none"]},
                    "last_line": {"type": "integer"},
                    "anchor": {"type": "string", "maxLength": 160},
                },
                "required": ["evidence_key", "last_line", "anchor"],
                "additionalProperties": False,
            },
        },
        "required": ["value", "justification", "stopping_point"],
        "additionalProperties": False,
    }


def _ask_oracle(question: str, menu: List[str], evidence: dict,
                *, multi: bool = False, context: str = "",
                progress: str = "", request_id: str = "") -> Dict[str, Any]:
    """One semantic-inference lookup, constrained to the closed menu.

    `progress` carries the derivation state the model would otherwise lack:
    the layers already derived and the evidence region already accounted for.
    Without it the model re-reads the identical bundle at every layer and
    re-derives the weakness it just produced (W6).
    """
    menu_block = "\n".join(f"  - {m}" for m in menu)
    prompt = (
        "You are performing one step of backward BF (NIST Bugs Framework) "
        "chain derivation. Answer with JSON only: "
        '{"value": <menu entry>, "justification": <one short paragraph '
        'citing the evidence>, "stopping_point": {"evidence_key": <the '
        'evidence you read>, "last_line": <last line number you accounted '
        'for, 0 if not line addressable>, "anchor": <a short verbatim '
        "excerpt at that point>}}.\n\n"
        f"Question: {question}\n"
        f"{progress}"
        f"{('Context so far: ' + context + chr(10)) if context else ''}"
        f"Legal menu (choose {'one or more' if multi else 'exactly one'}):\n"
        f"{menu_block}\n\nEvidence:\n{_render_evidence(evidence)}\nJSON:"
    )
    journey.log_event(request_id, "empirical_llm_request",
                      question=question[:160], menu_size=len(menu),
                      multi=multi, prompt_len=len(prompt),
                      has_progress=bool(progress))
    raw = call_llm(
        prompt,
        base_url=config.LLM_BASE_URL,
        model=config.LLM_MODEL,
        timeout=config.LLM_TIMEOUT,
        max_tokens=min(int(config.LLM_MAX_TOKENS), 800),
        json_schema=_menu_schema(menu, multi),
        schema_name="bf_menu_choice",
        temperature=0,
        api_mode=config.LLM_API_MODE,
    )
    # call_llm returns the parsed JSON object for schema-constrained calls;
    # normalize defensively in case a raw string leaks through.
    if isinstance(raw, str):
        raw = json.loads(extract_first_json(raw) or "{}")
    value = raw.get("value")
    just = str(raw.get("justification") or "").strip()
    stop = _normalize_stopping_point(raw.get("stopping_point"))
    journey.log_event(request_id, "empirical_llm_response",
                      value=value, stopping_point=stop)
    if multi:
        vals = [v for v in (value or []) if v in menu]
        if not vals:
            raise LLMError("oracle returned no legal menu entry")
        return {"value": vals, "justification": just, "stopping_point": stop}
    if value not in menu:
        raise LLMError(f"oracle returned a value outside the menu: {value!r}")
    return {"value": value, "justification": just, "stopping_point": stop}


def _normalize_stopping_point(raw) -> Dict[str, Any]:
    """Coerce the oracle's stopping point into the recorded cursor shape.

    A model that omits or malforms the field must not crash a walkthrough, so
    an unusable value degrades to the explicit "none" cursor and is recorded
    as such rather than guessed at.
    """
    if not isinstance(raw, dict):
        return {"evidence_key": "none", "last_line": 0, "anchor": ""}
    key = raw.get("evidence_key")
    if key not in CODE_EVIDENCE_KEYS:
        key = "none"
    try:
        line = int(raw.get("last_line") or 0)
    except (TypeError, ValueError):
        line = 0
    return {"evidence_key": key, "last_line": max(0, line),
            "anchor": str(raw.get("anchor") or "")[:160]}


# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------
class DerivationSession:
    """One CVE's step-wise derivation: evidence, layers, audit, cursor."""

    def __init__(self, cve: str):
        self.id = uuid.uuid4().hex[:12]
        self.cve = cve.upper().strip()
        self.created = time.time()
        self.evidence: Optional[dict] = None
        self.evidence_summary: Optional[dict] = None
        self.failure: Optional[List[str]] = None
        self.layers: List[Dict[str, Any]] = []   # backward order: [S1, S2, ..]
        self.audit: List[Dict[str, Any]] = []
        self.done = False
        self.error: Optional[str] = None
        self._cursor = 0   # index into the plan; audit may carry extra notes
        # W6: the evidence cursor. `evidence_cursor` is the furthest point the
        # derivation has accounted for, per evidence key; `cursor_history`
        # keeps one entry per oracle answer so the operator can audit how the
        # reading advanced. Both are reported in state().
        self.evidence_cursor: Dict[str, Dict[str, Any]] = {}
        self.cursor_history: List[Dict[str, Any]] = []
        self.request_id = journey.new_request_id()
        self._plan: List[Dict[str, Any]] = self._initial_plan()

    # -- plan -------------------------------------------------------------
    def _initial_plan(self) -> List[Dict[str, Any]]:
        return [
            {"label": "FAILURE-LOOKUP", "layer": 0},
            {"label": "CONSEQUENCE-LOOKUP", "layer": 1},
        ]

    def _extend_plan_for_layer(self, n: int) -> None:
        self._plan.extend([
            {"label": "CLASS-LOOKUP", "layer": n},
            {"label": "OPERATION-LOOKUP", "layer": n},
            {"label": "CAUSE-LOOKUP", "layer": n},
            {"label": "OP-ATTR-LOOKUP:Mechanism", "layer": n},
            {"label": "OP-ATTR-LOOKUP:Source Code", "layer": n},
            {"label": "OP-ATTR-LOOKUP:Execution Space", "layer": n},
            {"label": "OPN-ATTR-TYPE-LOOKUP", "layer": n},
            # OPN-ATTR-VAL steps are appended once the types are known
            {"label": "STOPPING-TEST", "layer": n},
        ])

    # -- helpers ----------------------------------------------------------
    def _layer(self, n: int) -> Dict[str, Any]:
        while len(self.layers) < n:
            self.layers.append({"n": len(self.layers) + 1, "attributes": {},
                                "operand_attributes": {}})
        return self.layers[n - 1]

    def _record(self, label: str, layer: int, mode: str, query: str,
                result: Any, justification: str = "",
                stopping_point: Optional[Dict[str, Any]] = None
                ) -> Dict[str, Any]:
        rec = {
            "step": len(self.audit) + 1,
            "label": label,
            "layer": layer,
            "mode": mode,              # "deterministic" | "llm"
            "query": query,
            "result": result,
            "justification": justification,
        }
        if stopping_point is not None:
            rec["stopping_point"] = stopping_point
            self._advance_cursor(label, layer, stopping_point)
        self.audit.append(rec)
        journey.log_event(self.request_id, "empirical_step",
                          cve=self.cve, step=rec["step"], label=label,
                          layer=layer, mode=mode, result=result,
                          stopping_point=stopping_point)
        return rec

    # -- W6: evidence cursor ---------------------------------------------
    def _advance_cursor(self, label: str, layer: int,
                        sp: Dict[str, Any]) -> None:
        """Record one stopping point and advance the per-key high-water mark.

        The cursor only ever moves forward: a later step that reports an
        earlier line has read behind the derivation, which must not rewind the
        region already accounted for.
        """
        self.cursor_history.append(
            {"step": len(self.audit) + 1, "label": label, "layer": layer, **sp})
        key = sp.get("evidence_key")
        if not key or key == "none":
            return
        prev = self.evidence_cursor.get(key)
        if prev is None or sp.get("last_line", 0) > prev.get("last_line", 0):
            self.evidence_cursor[key] = {
                "last_line": sp.get("last_line", 0),
                "anchor": sp.get("anchor", ""),
                "by_step": len(self.audit) + 1,
                "by_label": label,
            }

    def _progress_block(self, n: int) -> str:
        """The derivation progress the model would otherwise not have.

        Three parts, each a fact the engine holds and the model cannot infer
        from the evidence bundle alone: the weaknesses already derived, the
        evidence region already accounted for, and the operations that may
        legally flow into the downstream operation. The flow list is drawn
        from the pinned flow tables and is offered as guidance, not as a
        filter: SP 800-231 does not enumerate cross-class adjacency
        exhaustively, so a value absent from the tables is not thereby
        illegal.
        """
        parts = []
        derived = [l for l in self.layers[:max(0, n - 1)] if l.get("class")]
        if derived:
            rows = "; ".join(
                f'S{l["n"]} {l.get("class")} '
                f'({l.get("operation")}, cause {l.get("cause")})'
                for l in derived)
            parts.append(
                "Already derived, do not re-derive these weaknesses: "
                f"{rows}. You are deriving the next weakness UPSTREAM of "
                "them, which must explain how their cause arose.")
        if self.evidence_cursor:
            marks = "; ".join(
                f'{k} up to line {v["last_line"]}'
                + (f' (anchor: {v["anchor"]})' if v.get("anchor") else "")
                for k, v in sorted(self.evidence_cursor.items()))
            parts.append(
                f"Evidence already accounted for: {marks}. Continue from the "
                "next line onward; do not restate a weakness derived from a "
                "region already accounted for.")
        if n >= 2 and len(self.layers) >= n - 1:
            downstream = self.layers[n - 2].get("operation")
            if downstream:
                legal = sorted(
                    op for op, nxt in V.OPERATION_FLOW.items()
                    if downstream in nxt)
                if legal:
                    parts.append(
                        f'Operations observed to flow into "{downstream}" in '
                        f'the pinned flow tables: {", ".join(legal)}. Treat '
                        "this as guidance, not as an exhaustive rule.")
        return ("Derivation progress:\n  " + "\n  ".join(parts) + "\n"
                if parts else "")

    def next_step_label(self) -> Optional[str]:
        if self.done or self.error:
            return None
        if self._cursor < len(self._plan):
            p = self._plan[self._cursor]
            return f"{p['label']} (layer S{p['layer']})"
        return None

    # -- the step executor -------------------------------------------------
    def execute_next(self) -> Dict[str, Any]:
        if self.done:
            raise RuntimeError("derivation already complete")
        if self.evidence is None:
            raise RuntimeError("collect evidence before executing steps")
        if self._cursor >= len(self._plan):
            raise RuntimeError("no step planned; internal cursor error")
        step = self._plan[self._cursor]
        self._cursor += 1
        label, n = step["label"], step["layer"]

        if label == "FAILURE-LOOKUP":
            ans = _ask_oracle(
                "Which BF failure classes (_FLR) does this CVE lead to?",
                V.FAILURE_CLASSES, self.evidence, multi=True,
                progress=self._progress_block(1), request_id=self.request_id)
            self.failure = ans["value"]
            return self._record(
                label, 0, "llm",
                'TABLE_A [type=_FLR] [definition =~ CVE.Description] '
                '.{Member Class}', ans["value"], ans["justification"],
                stopping_point=ans["stopping_point"])

        if label == "CONSEQUENCE-LOOKUP" and n == 1:
            ans = _ask_oracle(
                "Which BF final error is the exploitable end of this CVE?",
                V.ALL_FINAL_ERROR_VALUES, self.evidence,
                progress=self._progress_block(1),
                request_id=self.request_id)
            layer = self._layer(1)
            layer["consequence"] = ans["value"]
            self._extend_plan_for_layer(1)
            return self._record(
                label, 1, "llm",
                'TABLE_E [definition =~ CVE.Description] '
                '.{Final-Error Value}', ans["value"], ans["justification"],
                stopping_point=ans["stopping_point"])

        if label == "CLASS-LOOKUP":
            layer = self._layer(n)
            cn = layer["consequence"]
            # deterministic when the consequence is a final error whose
            # category pins the class; otherwise a constrained decision
            cat = next((c for c, vals in V.FINAL_ERROR_VALUES.items()
                        if cn in vals), None)
            if cat and cat in FINAL_ERROR_CATEGORY_TO_CLASS:
                cls = FINAL_ERROR_CATEGORY_TO_CLASS[cat]
                layer["class"] = cls
                rec = self._record(
                    label, n, "deterministic",
                    f'TABLE_E [Final-Error Value = "{cn}"] .{{Class}}',
                    cls, f'final-error category "{cat}" pins the class')
            else:
                ans = _ask_oracle(
                    f'Which BF weakness class produces the error "{cn}" '
                    f"in this CVE?", V.WEAKNESS_CLASSES, self.evidence,
                    context=self._context_line(n),
                    progress=self._progress_block(n), request_id=self.request_id)
                layer["class"] = ans["value"]
                rec = self._record(
                    label, n, "llm",
                    f'TABLE_D [Fault/Error Value = "{cn}"] .{{Class}}',
                    ans["value"], ans["justification"],
                    stopping_point=ans["stopping_point"])
            # crossing note: the fault type dimension changes class type
            if n > 1:
                prev_cls = self._layer(n - 1)["class"]
                ct_prev = self._class_type(prev_cls)
                ct_now = self._class_type(layer["class"])
                if ct_prev and ct_now and ct_prev != ct_now:
                    self._record(
                        "CROSSING-NOTE", n, "deterministic",
                        "class-type crossing check",
                        f"{ct_prev} -> {ct_now}",
                        "meaningful value propagation across class types "
                        "(SP 800-231, vulnerability specification model)")
            return rec

        if label == "OPERATION-LOOKUP":
            layer = self._layer(n)
            menu = V.OPERATIONS_BY_CLASS[layer["class"]]
            ans = _ask_oracle(
                f'Which {layer["class"]} operation does the evidence show? '
                "Score the full menu and keep exactly one.",
                menu, self.evidence, context=self._context_line(n),
                progress=self._progress_block(n), request_id=self.request_id)
            layer["operation"] = ans["value"]
            return self._record(
                label, n, "llm",
                f'TABLE_B [Class = {layer["class"]}] '
                '[definitions =~ Description, Code] .{Operation}',
                ans["value"], ans["justification"],
                stopping_point=ans["stopping_point"])

        if label == "CAUSE-LOOKUP":
            layer = self._layer(n)
            menu = list(V.BUG_VALUES) + list(V.ALL_FAULT_VALUES)
            ans = _ask_oracle(
                f'What caused the operation "{layer["operation"]}" to '
                "misbehave here: a Bug (improper operation) or a Fault "
                "(improper operand)? Name the exact value.",
                menu, self.evidence, context=self._context_line(n),
                progress=self._progress_block(n), request_id=self.request_id)
            layer["cause"] = ans["value"]
            layer["cause_kind"] = ("bug" if ans["value"] in V.BUG_VALUES
                                   else "fault")
            return self._record(
                label, n, "llm",
                '(TABLE_C ∪ TABLE_D) [class, facet =~ Code, '
                'ObjectOf(Op)] .{Value}',
                ans["value"], ans["justification"],
                stopping_point=ans["stopping_point"])

        if label.startswith("OP-ATTR-LOOKUP:"):
            attr = label.split(":", 1)[1]
            layer = self._layer(n)
            ans = _ask_oracle(
                f'Which "{attr}" value applies to the operation '
                f'"{layer["operation"]}" at this link?',
                OPERATION_ATTRIBUTES[attr], self.evidence,
                context=self._context_line(n),
                progress=self._progress_block(n), request_id=self.request_id)
            layer["attributes"][attr] = ans["value"]
            return self._record(
                label, n, "llm",
                f'TABLE_G [Class = {layer["class"]}] '
                f'[Attribute type = "{attr}"] .{{Value}}',
                ans["value"], ans["justification"],
                stopping_point=ans["stopping_point"])

        if label == "OPN-ATTR-TYPE-LOOKUP":
            layer = self._layer(n)
            ans = _ask_oracle(
                "Which operand attribute facets are load-bearing at this "
                "link (the facets the cause and consequence actually ride "
                "on)?", OPERAND_ATTRIBUTE_TYPES, self.evidence, multi=True,
                context=self._context_line(n),
                progress=self._progress_block(n), request_id=self.request_id)
            layer["operand_types"] = ans["value"]
            # append one value lookup per selected facet, before the
            # stopping test of this layer
            stop_i = next(k for k in range(len(self._plan) - 1, -1, -1)
                          if self._plan[k]["label"] == "STOPPING-TEST"
                          and self._plan[k]["layer"] == n)
            for j, facet in enumerate(ans["value"]):
                self._plan.insert(stop_i + j, {
                    "label": f"OPN-ATTR-VAL-LOOKUP:{facet}", "layer": n})
            return self._record(
                label, n, "llm",
                'TABLE_H [facet =~ Cause, Code, Advisory] '
                '.{Attribute type}', ans["value"], ans["justification"],
                stopping_point=ans["stopping_point"])

        if label.startswith("OPN-ATTR-VAL-LOOKUP:"):
            facet = label.split(":", 1)[1]
            layer = self._layer(n)
            ans = _ask_oracle(
                f'Which "{facet}" value does the evidence show for the '
                "operand of this link?", OPERAND_ATTRIBUTES[facet],
                self.evidence, context=self._context_line(n),
                progress=self._progress_block(n), request_id=self.request_id)
            layer["operand_attributes"][facet] = ans["value"]
            return self._record(
                label, n, "llm",
                f'TABLE_H [Attribute type = "{facet}"] .{{Value}}',
                ans["value"], ans["justification"],
                stopping_point=ans["stopping_point"])

        if label == "STOPPING-TEST":
            layer = self._layer(n)
            is_bug = layer.get("cause_kind") == "bug"
            rec = self._record(
                label, n, "deterministic",
                "cause ∈ TABLE_C (Bug)?",
                "BUG: root found, chain complete" if is_bug
                else "FAULT: climb one link",
                "a bug is an improper operation and ends the chain; a "
                "fault is an improper operand and points one link back")
            if is_bug or n >= MAX_LAYERS:
                if not is_bug:
                    self.error = (f"layer bound {MAX_LAYERS} reached "
                                  "without a bug; derivation aborted")
                self.done = True
            else:
                nxt = self._layer(n + 1)
                nxt["consequence"] = layer["cause"]
                self._record(
                    "CONSEQUENCE-LOOKUP", n + 1, "deterministic",
                    f'S{n}.cause becomes S{n + 1}.consequence '
                    "(error out equals fault in)", layer["cause"],
                    "the linking rule of the BF propagation model")
                self._extend_plan_for_layer(n + 1)
            return rec

        raise RuntimeError(f"unknown step label: {label}")

    # -- projections --------------------------------------------------------
    def _class_type(self, cls: str) -> Optional[str]:
        for ct, members in V.CLASS_TYPES.items():
            if cls in members:
                return ct
        return None

    def _context_line(self, n: int) -> str:
        parts = []
        for l in self.layers[:n]:
            parts.append(
                f'S{l["n"]}: class={l.get("class")}, '
                f'op={l.get("operation")}, cause={l.get("cause")}, '
                f'consequence={l.get("consequence")}')
        return " | ".join(parts)

    def chain(self) -> Dict[str, Any]:
        """The chain in the application's canonical shape (root first)."""
        weaknesses = []
        for l in reversed(self.layers):
            weaknesses.append({
                "class": l.get("class"),
                "cause": l.get("cause"),
                "operation": l.get("operation"),
                "consequence": l.get("consequence"),
                "attributes": dict(l.get("attributes") or {}),
                "operand_attributes": dict(l.get("operand_attributes") or {}),
            })
        return {"cve": self.cve, "failure": list(self.failure or []),
                "weaknesses": weaknesses,
                "complete": self.done and not self.error}

    def state(self) -> Dict[str, Any]:
        return {
            "session_id": self.id,
            "cve": self.cve,
            "evidence_collected": self.evidence is not None,
            "evidence_summary": self.evidence_summary,
            "steps_executed": len(self.audit),
            "next_step": self.next_step_label(),
            "done": self.done,
            "error": self.error,
            "failure": self.failure,
            "layers": self.layers,
            "audit": self.audit,
            # W6: what the derivation has already accounted for, so the
            # operator can audit that the reading advanced instead of
            # re-reading the same region at every layer.
            "evidence_cursor": self.evidence_cursor,
            "cursor_history": self.cursor_history,
            "request_id": self.request_id,
        }


# module-level registry (in-memory, per-process, mirrors evidence cache style)
_SESSIONS: Dict[str, DerivationSession] = {}


def create_session(cve: str) -> DerivationSession:
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve.upper().strip()):
        raise ValueError("not a CVE identifier")
    s = DerivationSession(cve)
    _SESSIONS[s.id] = s
    return s


def get_session(sid: str) -> DerivationSession:
    s = _SESSIONS.get(sid)
    if s is None:
        raise KeyError(sid)
    return s


def evidence_details(bundle: dict) -> dict:
    """Per-type identity behind each evidence pill (W2).

    The summary answers "how many"; this answers "which ones, and why not".
    Every value is read from the already-collected, already-stripped bundle,
    so this view fetches nothing and can disclose nothing the derivation did
    not itself receive.
    """
    def _items(key):
        val = bundle.get(key)
        if not val:
            return []
        if isinstance(val, list):
            return val
        return [val]

    def _describe(key):
        out = []
        for item in _items(key):
            if isinstance(item, dict):
                out.append({k: (str(v)[:300] if not isinstance(v, (int, float,
                                                                   bool))
                                else v)
                            for k, v in item.items()
                            if k in ("source", "url", "reason", "detail",
                                     "path", "title", "sha", "repo", "tags",
                                     "lines", "language")})
            else:
                text = str(item)
                out.append({"chars": len(text), "preview": text[:300]})
        return out

    failures = [
        {"source": f.get("source", ""), "url": f.get("url", ""),
         "reason": f.get("reason", "fetch_error"),
         "detail": str(f.get("detail", ""))[:300]}
        for f in _items("fetch_failures") if isinstance(f, dict)]

    return {
        "advisory_text": _describe("advisory_text"),
        "description": _describe("description"),
        "patch_diff": _describe("patch_diff"),
        "issue_report": _describe("issue_report"),
        "source_file": _describe("source_file"),
        "advisory_pages": _describe("advisory_pages"),
        "references": _describe("references"),
        "fetch_failures": failures,
    }


def summarize_evidence(bundle: dict) -> dict:
    """The user-facing 'types of evidence successfully collected' view."""
    def _n(x):
        if isinstance(x, list):
            return len(x)
        return 1 if x else 0
    return {
        "advisory_text": bool(bundle.get("advisory_text")),
        "description": bool(bundle.get("description")),
        "patch_diff": _n(bundle.get("patch_diff")),
        "issue_report": _n(bundle.get("issue_report")),
        "source_file": _n(bundle.get("source_file")),
        "advisory_pages": _n(bundle.get("advisory_pages")),
        "references": _n(bundle.get("references")),
        "fetch_failures": _n(bundle.get("fetch_failures")),
    }
