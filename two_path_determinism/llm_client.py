#!/usr/bin/env python3
"""LLM boundary for the CVE-to-BF generate seam (vLLM /v1/completions).

This module is deliberately free of FastAPI so every function here is unit
testable without a server. It holds the three pure pieces the generate route
composes:

  build_prompt(cve, evidence, exemplars) -> str
      Assembles ONE prompt string (text-completions, not chat) that hands the
      model the closed BF vocabulary from bf_vocab.py, the exact output schema,
      the per-CVE evidence, and one or more worked exemplars. Reusing the
      vocabulary lists from bf_vocab.py (not retyping them) is the single most
      important determinism step: the model is told to speak only the taxa the
      verifier already knows.

  call_llm(prompt, ...) -> dict
      Posts to {base_url}/completions with temperature 0, a bounded max_tokens,
      and stop sequences, enforces a timeout, strips Gemma control tokens,
      extracts the first JSON object, and parses it. On any failure it raises a
      typed LLMError; it never returns a half-formed chain. Uses httpx when
      present and falls back to the standard library urllib, so it works whether
      or not httpx is pinned.

  coerce_to_chain(raw, cve) -> dict
      The no-fabrication shaper. It validates the model JSON against the flat
      schema the verifier consumes and canonicalizes every value through
      bf_vocab.canonicalize. A missing key or an unrecognizable value is NOT
      guessed: the offending field is replaced with an explicit sTODO_
      placeholder, which the verifier then rejects cleanly. This extends the
      no-fabrication invariant to the model boundary: the model may say
      anything, but only canonicalized, schema-valid taxa pass the gate.

The target schema (what verify_chain and _chain_to_rdf consume):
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

import json
import logging
import re
from typing import List, Optional

logger = logging.getLogger("cve2bf.llm")

import bf_vocab as V

# ---------------------------------------------------------------------------
# Typed errors. call_llm raises one of these; the route turns it into a
# structured accepted:false response and a reject-log line, never a 500.
# ---------------------------------------------------------------------------
class LLMError(Exception):
    """Base class for every LLM-boundary failure."""
    reason = "llm_error"


class LLMUnreachable(LLMError):
    reason = "llm_unreachable"


class LLMTimeout(LLMError):
    reason = "llm_timeout"


class LLMHTTPError(LLMError):
    reason = "llm_http_error"


class LLMParseError(LLMError):
    reason = "llm_unparseable"


# ---------------------------------------------------------------------------
# Output hygiene for a BASE completion model.
# The /v1/completions probe showed the model drifts into code and leaks Gemma
# control tokens such as <unused53>. We strip the known special tokens and any
# <unusedNN>, then brace-match the first JSON object so wrapper text, leaked
# tokens, or a trailing </json> sentinel do not break parsing.
# ---------------------------------------------------------------------------
_GEMMA_SPECIAL = (
    "<bos>", "<eos>", "<pad>", "<start_of_turn>", "<end_of_turn>",
    "<end_of_text>", "<json>", "</json>",
)


def strip_control_tokens(text: str) -> str:
    if not text:
        return text or ""
    text = re.sub(r"<unused\d+>", " ", text)
    for tok in _GEMMA_SPECIAL:
        text = text.replace(tok, " ")
    return text


def extract_first_json(text: str) -> Optional[str]:
    """Return the first balanced {...} object in text, or None.

    Tracks string state so a brace inside a JSON string value does not change
    depth, and respects backslash escaping inside strings.
    """
    if not text:
        return None
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return None


# ---------------------------------------------------------------------------
# Prompt assembly (text-completions). build_prompt is pure: it reads the closed
# vocabulary from bf_vocab.py and takes the per-CVE evidence and exemplars from
# the caller, so the catalogue coupling stays in the app layer.
# ---------------------------------------------------------------------------
def _vocab_block() -> str:
    ops_by_class = "\n".join(
        f"    {cls}: {', '.join(ops)}"
        for cls, ops in V.OPERATIONS_BY_CLASS.items())
    bugs = ", ".join(V.BUG_VALUES)
    faults = ", ".join(sorted(V.ALL_FAULT_VALUES))
    finals = ", ".join(sorted(V.ALL_FINAL_ERROR_VALUES))
    failures = ", ".join(V.FAILURE_CLASSES)
    classes = ", ".join(V.WEAKNESS_CLASSES)
    return (
        "CLOSED BF VOCABULARY (NIST SP 800-231). Use ONLY these exact strings.\n"
        f"  WEAKNESS CLASSES ({len(V.WEAKNESS_CLASSES)}): {classes}\n"
        "  OPERATIONS, one fixes its class (do not mix an operation with a "
        "different class):\n"
        f"{ops_by_class}\n"
        f"  ROOT-CAUSE BUG VALUES (only the first weakness may use a bug): "
        f"{bugs}\n"
        f"  FAULT VALUES (propagating cause or consequence): {faults}\n"
        f"  FINAL-ERROR VALUES (only the last weakness): {finals}\n"
        f"  FAILURE CLASSES: {failures}\n"
    )


_SCHEMA_BLOCK = (
    "OUTPUT SCHEMA. Emit ONE JSON object, nothing else, wrapped in <json> and "
    "</json>:\n"
    '  {"cve": "<id>", "weaknesses": [ {"step": <int from 1>, '
    '"class": "<weakness class>", "cause": "<bug or fault value>", '
    '"operation": "<operation>", "consequence": "<error or final-error value>", '
    '"is_final": <true|false>} ], "failures": [ {"class": "<failure class>"} ] }\n'
)

_RULES_BLOCK = (
    "RULES.\n"
    "  1. Exactly one cause, one operation, one consequence per weakness.\n"
    "  2. The first weakness cause is a bug; later causes are fault values.\n"
    "  3. The operation must belong to the weakness class shown above.\n"
    "  4. Each consequence is the next weakness cause (the chain propagates).\n"
    "  5. Exactly one weakness has is_final true; it must be the last one and "
    "its consequence is a final-error value.\n"
    "  6. List at least one failure class.\n"
    "  7. Output JSON only, between <json> and </json>. No prose, no code.\n"
)


def _render_evidence(evidence) -> str:
    if evidence is None:
        return "  (no structured evidence supplied)\n"
    if isinstance(evidence, str):
        return "  " + evidence.strip().replace("\n", "\n  ") + "\n"
    if isinstance(evidence, dict):
        # clean fetched evidence first, then any legacy fields
        order = ("advisory_text", "cwe_mappings", "cvss", "affected_products",
                 "advisory_pages", "patch_diff", "issue_report",
                 "linked_pages", "repo_pages",
                 "source_file", "code_locations",
                 "references_tagged", "references", "description",
                 "generated_description",
                 "chain_links_raw", "definitions", "evidence_links",
                 "source_url")
        lines = []
        for key in order:
            if key not in evidence or not evidence[key]:
                continue
            val = evidence[key]
            if key == "references_tagged" and isinstance(val, list):
                if "references" in evidence:
                    # the tagged form supersedes the plain URL list
                    evidence = {k: v for k, v in evidence.items()
                                if k != "references"}
                rendered = "\n".join(
                    f"{r.get('url', '')}"
                    + (f"  [{'; '.join(r.get('tags') or [])}]"
                       if r.get("tags") else "")
                    for r in val if isinstance(r, dict))
            elif key == "cwe_mappings" and isinstance(val, list):
                rendered = (", ".join(str(v) for v in val)
                            + "  (NVD-assigned CWE context only; derive the "
                              "BF chain independently from the evidence)")
            elif key in ("advisory_pages", "linked_pages", "repo_pages") \
                    and isinstance(val, list):
                rendered = "\n---\n".join(
                    f"[{p.get('url', '')}]\n{p.get('text', '')}"
                    for p in val if isinstance(p, dict))
            elif isinstance(val, str):
                rendered = val
            elif isinstance(val, list) and all(isinstance(x, str) for x in val):
                rendered = "\n---\n".join(val)
            else:
                rendered = json.dumps(val, ensure_ascii=False)
            lines.append(f"  {key}:\n  "
                         + rendered.replace("\n", "\n  "))
        # the model is told explicitly what could NOT be fetched, so it never
        # assumes evidence it was not given
        limits = []
        if evidence.get("fetch_note"):
            limits.append(str(evidence["fetch_note"]))
        for f in evidence.get("fetch_failures") or []:
            if isinstance(f, dict):
                limits.append(f"- {f.get('url', '(unknown url)')} "
                              f"({f.get('reason', 'fetch_error')}: "
                              f"{f.get('detail', '')})")
        if limits:
            lines.append(
                "  EVIDENCE LIMITATIONS: the following referenced resources "
                "could not be retrieved and are NOT available to you:\n  "
                + "\n  ".join(limits)
                + "\n  Base the mapping only on the evidence shown above; "
                  "do not assume the content of unavailable resources.")
        return ("\n".join(lines) + "\n") if lines else \
            "  (no structured evidence supplied)\n"
    return f"  {evidence}\n"


def _render_exemplar(ex: dict) -> str:
    chain_json = json.dumps(
        {"cve": ex.get("cve"),
         "weaknesses": ex.get("chain", {}).get("weaknesses", []),
         "failures": ex.get("chain", {}).get("failures", [])},
        ensure_ascii=False)
    return (
        f"EXAMPLE for {ex.get('cve')}\n"
        f"Evidence:\n{_render_evidence(ex.get('evidence'))}"
        f"Answer:\n<json>{chain_json}</json>\n"
    )


def build_prompt(cve: str, evidence=None,
                 exemplars: Optional[List[dict]] = None) -> str:
    """Assemble the full text-completions prompt string for one CVE."""
    parts = [
        "You map a CVE to its NIST Bugs Framework (BF) weakness chain.",
        "A BF chain is an ordered list of weaknesses; each weakness is "
        "(cause, operation) -> consequence; the consequence of one weakness is "
        "the cause of the next; the last consequence is a final error that "
        "enables a failure.",
        "",
        _vocab_block(),
        "",
        _SCHEMA_BLOCK,
        "",
        _RULES_BLOCK,
        "",
    ]
    for ex in (exemplars or []):
        parts.append(_render_exemplar(ex))
        parts.append("")
    parts.append(f"NOW MAP {cve}.")
    parts.append("Evidence:")
    parts.append(_render_evidence(evidence))
    parts.append(f"Answer for {cve}:")
    parts.append("<json>")
    return "\n".join(parts)


# Stop sequences: end at the closing sentinel, and cut the base model's known
# drift into a new example, an evidence block, or a leaked control token.
DEFAULT_STOP = ["</json>", "\n\nEXAMPLE", "\n\nNOW MAP", "\nEvidence:", "<unused"]


def _render_history(history, char_budget, max_rounds):
    """The prior request-response trajectory for this CVE, most recent last:
    each earlier attempt's chain and why it was rejected. Trimmed to the most
    recent `max_rounds` (0 = no cap) and then to whatever fits `char_budget`,
    oldest dropped first; a dropped-count note is prepended. Values are
    sanitized so no internal sTODO_ marker reaches the model."""
    hist = list(history or [])
    if max_rounds and len(hist) > max_rounds:
        hist = hist[-max_rounds:]
    if not hist:
        return []
    lines = []
    for k, h in enumerate(hist, start=1):
        iss = "; ".join(h.get("issues") or ["rejected"])
        lines.append(f"- attempt {k} [{h.get('label')}]: chain "
                     f"{h.get('order')} | rejected: {iss}")
    budget = (char_budget or 10 ** 9)
    kept, used, dropped = [], 0, 0
    for ln in reversed(lines):          # keep newest first within the budget
        if used + len(ln) + 1 <= budget:
            kept.append(ln); used += len(ln) + 1
        else:
            dropped += 1
    kept.reverse()
    head = ["PRIOR ATTEMPTS for this CVE (most recent last). Each was "
            "rejected; do NOT repeat any of them:"]
    if dropped:
        head.append(f"  ({dropped} older attempt(s) omitted for length.)")
    return head + kept + [""]


def build_feedback_prompt(base_prompt: str, cve: str, previous_chain: dict,
                          mismatch_locations: list, round_no: int,
                          history=None, char_budget=None,
                          history_rounds=0) -> str:
    """The follow-up prompt for one feedback round. It carries the full prior
    request-response trajectory for this CVE (every earlier attempt's chain and
    why it was rejected, budget-trimmed), then the model's own most recent
    answer and WHERE it mismatches the reference (locations only: length, step
    and axis names, failure classes). It NEVER carries the expected values, so
    the model must re-derive from the evidence rather than transcribe the
    reference."""
    problems = previous_chain.get("parse_problems") or []
    # rebuild the shown chain with the model's OWN raw text where a value could
    # not be parsed, so no internal sTODO_ marker is ever forwarded to it.
    raw_by_loc_axis = {(p.get("location"), p.get("axis")): p.get("raw")
                       for p in problems}
    shown_ws = []
    for w in previous_chain.get("weaknesses") or []:
        wc = dict(w)
        where = f"weakness {w.get('step')}"
        for ax in ("class", "cause", "operation", "consequence"):
            if isinstance(wc.get(ax), str) and wc[ax].startswith("sTODO_"):
                rawv = raw_by_loc_axis.get((where, ax))
                wc[ax] = rawv if rawv else "MISSING"
        shown_ws.append(wc)
    shown_fs = []
    for f in previous_chain.get("failures") or []:
        fc = dict(f) if isinstance(f, dict) else {"class": f}
        if isinstance(fc.get("class"), str) and \
                fc["class"].startswith("sTODO_"):
            fc["class"] = "MISSING"
        shown_fs.append(fc)
    prev = json.dumps({"cve": previous_chain.get("cve"),
                       "weaknesses": shown_ws, "failures": shown_fs},
                      ensure_ascii=False)

    fb = [base_prompt.rstrip(), "", f"FEEDBACK ROUND {round_no}."]
    # size the trajectory to whatever budget remains after the fixed parts
    _fixed = [f"Your previous answer for {cve} was:", prev]
    _spent = len("\n".join(fb + _fixed)) + 400   # margin for corrections/tail
    fb += _render_history(history, (char_budget or 0) - _spent
                          if char_budget else None, history_rounds)
    fb += [f"Your previous answer for {cve} was:", prev]

    # (a) values the app could not parse: state the raw text and why, so the
    #     model can replace each with a legal BF value.
    if problems:
        fb.append("SOME VALUES YOU WROTE ARE NOT VALID BF VOCABULARY and could "
                  "not be parsed. Replace each with a legal value from the "
                  "vocabulary listed above:")
        for p in problems:
            rawv = p.get("raw")
            desc = (f"you wrote '{rawv}'" if rawv else "no value was given")
            fb.append(f"- {p.get('location')} {p.get('axis')}: {desc}.")

    # (b) must-follow RULE violations the verifier flagged (names the rule).
    # error-severity violations, EXCLUDING any that merely quote an internal
    # sTODO_ placeholder (those are unparsed values, already reported above
    # with the model's own raw text; the marker must never reach the model).
    vios = [v for v in (previous_chain.get("verify_violations") or [])
            if v.get("severity") == "error"
            and "sTODO_" not in str(v.get("message", ""))]
    if vios:
        fb.append("Your answer VIOLATES these must-follow rules; fix each:")
        for v in vios:
            fb.append(f"- {v.get('location')}: {v.get('message')}")

    # (c) reference mismatch locations (locations only; never the values).
    if mismatch_locations:
        fb.append("It also does NOT match the reference mapping at these "
                  "locations:")
        fb += [f"- {m}" for m in mismatch_locations]

    fb += ["Re-derive the chain from the evidence above and correct every "
           "issue listed. Keep everything not listed.",
           f"Corrected answer for {cve}:", "<json>"]
    return "\n".join(fb)


def build_chain_schema() -> dict:
    """JSON Schema for a BF chain, with the closed SP 800-231 vocabulary encoded
    as enums on each axis. Passed to vLLM as the response_format json_schema so
    constrained decoding can only emit legal taxa at the token level. This makes
    the output format guaranteed and the vocabulary legal by construction; the
    verifier and the SME still judge semantic correctness (constrained decoding
    enforces structure, not meaning).

    Confirmed on vLLM 0.19.1rc1: /v1/completions accepts
    response_format {type: json_schema, json_schema: {name, schema}}.
    """
    weakness = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "step": {"type": "integer"},
            "class": {"type": "string", "enum": sorted(V.WEAKNESS_CLASSES)},
            "cause": {"type": "string", "enum": sorted(V.ALL_CAUSE_VALUES)},
            "operation": {"type": "string", "enum": sorted(V.ALL_OPERATIONS)},
            "consequence": {"type": "string",
                            "enum": sorted(V.ALL_CONSEQUENCE_VALUES)},
            "is_final": {"type": "boolean"},
        },
        "required": ["step", "class", "cause", "operation", "consequence",
                     "is_final"],
    }
    failure = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "class": {"type": "string", "enum": sorted(V.FAILURE_CLASSES)},
        },
        "required": ["class"],
    }
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "cve": {"type": "string"},
            "weaknesses": {"type": "array", "minItems": 1, "items": weakness},
            "failures": {"type": "array", "minItems": 1, "items": failure},
        },
        "required": ["cve", "weaknesses", "failures"],
    }


# ---------------------------------------------------------------------------
# Transport: httpx if available, else stdlib urllib. Either way a single POST.
# ---------------------------------------------------------------------------
def _post_json(url: str, payload: dict, timeout: float) -> dict:
    try:
        import httpx
    except ImportError:
        httpx = None

    if httpx is not None:
        try:
            resp = httpx.post(url, json=payload, timeout=timeout)
        except httpx.TimeoutException as exc:
            raise LLMTimeout(str(exc)) from exc
        except httpx.HTTPError as exc:
            raise LLMUnreachable(str(exc)) from exc
        if resp.status_code != 200:
            raise LLMHTTPError(f"{resp.status_code}: {resp.text[:300]}")
        try:
            return resp.json()
        except ValueError as exc:
            raise LLMParseError(f"non-JSON HTTP body: {resp.text[:300]}") \
                from exc

    # stdlib fallback (zero extra dependency)
    import urllib.request
    import urllib.error
    import socket
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as fh:
            body = fh.read().decode("utf-8")
    except socket.timeout as exc:
        raise LLMTimeout(str(exc)) from exc
    except urllib.error.HTTPError as exc:
        raise LLMHTTPError(f"{exc.code}: {exc.read()[:300]!r}") from exc
    except urllib.error.URLError as exc:
        raise LLMUnreachable(str(exc.reason)) from exc
    try:
        return json.loads(body)
    except ValueError as exc:
        raise LLMParseError(f"non-JSON HTTP body: {body[:300]}") from exc


def call_llm(prompt: str, *, base_url: str, model: str,
             timeout: float = 120.0, max_tokens: int = 1024,
             stop: Optional[List[str]] = None,
             json_schema: Optional[dict] = None,
             schema_name: str = "bf_chain",
             temperature: float = 0,
             repetition_penalty: float = 1.0,
             frequency_penalty: float = 0.0,
             presence_penalty: float = 0.0,
             api_mode: str = "completions",
             debug: Optional[dict] = None) -> dict:
    """POST a completion request and return the parsed chain dict.

    Determinism: temperature 0 (greedy) by default, top_p 1. When json_schema is
    given, the request carries response_format {type: json_schema, ...} so vLLM
    constrains the output to that schema (confirmed on vLLM 0.19.1rc1
    /v1/completions). Raises a typed LLMError on connection failure, timeout,
    non-200 (for example a schema the backend cannot build), or a body with no
    parseable JSON.

    If a debug dict is passed, it is filled with the raw completion text, the
    finish_reason, the round-trip latency, and the token usage, for journey
    logging. Capture never changes the return value or the control flow.
    """
    import time as _time
    chat = str(api_mode or "completions").strip().lower() == "chat"
    if chat:
        # /v1/chat/completions applies the served model\'s chat template
        # (the right transport for an instruct-tuned model such as
        # Qwen3-235B-A22B-Instruct-2507); same determinism, same
        # constrained decoding, same stop sequences.
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": int(max_tokens),
            "temperature": temperature,
            "top_p": 1,
            "stop": stop if stop is not None else DEFAULT_STOP,
        }
    else:
        payload = {
            "model": model,
            "prompt": prompt,
            "max_tokens": int(max_tokens),
            "temperature": temperature,
            "top_p": 1,
            "stop": stop if stop is not None else DEFAULT_STOP,
        }
    # anti-repetition penalties (vLLM): sent only when non-neutral, so a
    # default request is byte-identical to before.
    if float(repetition_penalty) != 1.0:
        payload["repetition_penalty"] = float(repetition_penalty)
    if float(frequency_penalty) != 0.0:
        payload["frequency_penalty"] = float(frequency_penalty)
    if float(presence_penalty) != 0.0:
        payload["presence_penalty"] = float(presence_penalty)
    if json_schema is not None:
        payload["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": schema_name, "schema": json_schema},
        }
    if debug is not None:
        # the full outbound request, journey-loggable: every scalar parameter
        # verbatim; the prompt by sha256 + length (verbatim at prompt_built);
        # the constant vocabulary schema by sha256 + size.
        import hashlib as _hashlib
        req_log = {k: v for k, v in payload.items()
                   if k not in ("prompt", "messages",
                                "response_format")}
        req_log["api_mode"] = "chat" if chat else "completions"
        req_log["prompt_sha256"] = _hashlib.sha256(
            prompt.encode("utf-8")).hexdigest()
        req_log["prompt_len"] = len(prompt)
        if json_schema is not None:
            _sj = json.dumps(json_schema, sort_keys=True).encode("utf-8")
            req_log["response_format"] = {
                "type": "json_schema", "name": schema_name,
                "schema_sha256": _hashlib.sha256(_sj).hexdigest(),
                "schema_bytes": len(_sj),
            }
        debug["request_payload"] = req_log
    _t0 = _time.perf_counter()
    _endpoint = "chat/completions" if chat else "completions"
    _url = f"{base_url.rstrip('/')}/{_endpoint}"
    if logger.isEnabledFor(logging.DEBUG):
        import hashlib as _hl
        logger.debug(
            "LLM request -> %s | model=%s max_tokens=%s "
            "temperature=%s top_p=1 constrained=%s api_mode=%s "
            "timeout=%ss rep_penalty=%s freq_penalty=%s pres_penalty=%s prompt_len=%d prompt_sha=%s stop=%s",
            _url, model, int(max_tokens), temperature,
            json_schema is not None,
            "chat" if chat else "completions", timeout,
            payload.get("repetition_penalty", 1.0),
            payload.get("frequency_penalty", 0.0),
            payload.get("presence_penalty", 0.0),
            len(prompt),
            _hl.sha256(prompt.encode("utf-8")).hexdigest()[:12],
            payload.get("stop"))
    try:
        body = _post_json(_url, payload, timeout)
    except LLMError as _exc:
        logger.debug(
            "LLM call FAILED after %s (%.1f ms): %s: %s",
            _url, (_time.perf_counter() - _t0) * 1000,
            type(_exc).__name__, _exc)
        raise
    _lat = round((_time.perf_counter() - _t0) * 1000, 1)
    if logger.isEnabledFor(logging.DEBUG):
        try:
            _ch = (body.get("choices") or [{}])[0]
            _fr = _ch.get("finish_reason")
            _usage = body.get("usage") or {}
        except Exception:  # noqa: BLE001
            _fr, _usage = None, {}
        logger.debug(
            "LLM response <- %s (%.1f ms) finish_reason=%s "
            "usage=%s", _url, _lat, _fr, _usage)
    if debug is not None:
        debug["latency_ms"] = _lat
        debug["temperature"] = temperature
        debug["constrained"] = json_schema is not None
        if isinstance(body, dict):
            debug["response_meta"] = {k: body.get(k) for k in
                                      ("id", "object", "created", "model")
                                      if k in body}
        try:
            _c0 = body["choices"][0]
            debug["finish_reason"] = _c0.get("finish_reason")
            debug["raw_text"] = ((_c0.get("message") or {}).get("content")
                                 if chat else _c0.get("text"))
        except (KeyError, IndexError, TypeError):
            pass
        if isinstance(body, dict) and body.get("usage"):
            debug["usage"] = body["usage"]
    try:
        if chat:
            text = body["choices"][0]["message"]["content"]
        else:
            text = body["choices"][0]["text"]
    except (KeyError, IndexError, TypeError) as exc:
        raise LLMParseError(f"unexpected completion envelope: "
                            f"{json.dumps(body)[:300]}") from exc
    cleaned = strip_control_tokens(text)
    blob = extract_first_json(cleaned)
    if blob is None:
        raise LLMParseError(f"no JSON object in model output: {cleaned[:300]}")
    try:
        return json.loads(blob)
    except ValueError as exc:
        raise LLMParseError(f"invalid JSON in model output: {blob[:300]}") \
            from exc


# ---------------------------------------------------------------------------
# The no-fabrication shaper. Never raises; unknown or missing values become an
# explicit sTODO_ placeholder so the verifier rejects them at tier 1.
# ---------------------------------------------------------------------------
_PLACEHOLDER = {
    "class": "sTODO_CLASS",
    "cause": "sTODO_CAUSE",
    "operation": "sTODO_OPERATION",
    "consequence": "sTODO_CONSEQUENCE",
    "failure": "sTODO_FAILURE",
}


def _legal(axis: str, value: Optional[str]) -> bool:
    if axis == "class":
        return value in V.WEAKNESS_CLASSES
    if axis == "operation":
        return value in V.ALL_OPERATIONS
    if axis == "cause":
        return value in V.ALL_CAUSE_VALUES
    if axis == "consequence":
        return value in V.ALL_CONSEQUENCE_VALUES
    if axis == "failure":
        return value in V.FAILURE_CLASSES
    return False


def _shape_axis(axis: str, raw_value, notes: list, where: str) -> str:
    """Canonicalize and validate one axis value; placeholder if not legal.

    Class and failure values are codes (DVR, MAD, IEX, ...) and are compared
    as-is. Cause, operation, and consequence values are first canonicalized
    through the legacy-alias map, then checked for membership.
    """
    if raw_value is None or not isinstance(raw_value, str) \
            or not raw_value.strip():
        notes.append(f"{where}: missing {axis}")
        return _PLACEHOLDER[axis]
    if axis in ("class", "failure"):
        value = raw_value.strip()
    else:
        value = V.canonicalize(raw_value)
    if _legal(axis, value):
        return value
    notes.append(f"{where}: unrecognized {axis} '{raw_value}'")
    return _PLACEHOLDER[axis]


def coerce_to_chain(raw: dict, cve: str, model: str = None) -> dict:
    """Shape model JSON into the flat verifier schema, no guessing."""
    notes: List[str] = []
    problems: List[dict] = []   # structured, per-axis, RAW value retained
    if not isinstance(raw, dict):
        notes.append("model output was not a JSON object")
        raw = {}

    raw_ws = raw.get("weaknesses")
    weaknesses = []
    if isinstance(raw_ws, list) and raw_ws:
        for i, w in enumerate(raw_ws, start=1):
            if not isinstance(w, dict):
                notes.append(f"weakness {i}: not an object")
                w = {}
            where = f"weakness {w.get('step', i)}"
            try:
                step = int(w.get("step", i))
            except (TypeError, ValueError):
                step = i
                notes.append(f"{where}: non-integer step, using {i}")
            shaped = {
                "step": step,
                "class": _shape_axis("class", w.get("class"), notes, where),
                "cause": _shape_axis("cause", w.get("cause"), notes, where),
                "operation": _shape_axis("operation", w.get("operation"),
                                         notes, where),
                "consequence": _shape_axis("consequence",
                                           w.get("consequence"), notes, where),
                "is_final": bool(w.get("is_final", False)),
            }
            for _ax in ("class", "cause", "operation", "consequence"):
                if isinstance(shaped[_ax], str) and \
                        shaped[_ax].startswith("sTODO_"):
                    _raw = w.get(_ax)
                    problems.append({
                        "location": where, "axis": _ax,
                        "raw": (_raw if isinstance(_raw, str) and _raw.strip()
                                else None)})
            weaknesses.append(shaped)
    else:
        notes.append("no weaknesses array in model output")
        weaknesses = [{
            "step": 1, "class": _PLACEHOLDER["class"],
            "cause": _PLACEHOLDER["cause"],
            "operation": _PLACEHOLDER["operation"],
            "consequence": _PLACEHOLDER["consequence"], "is_final": True,
        }]

    raw_fs = raw.get("failures")
    failures = []
    if isinstance(raw_fs, list) and raw_fs:
        for f in raw_fs:
            fc = f.get("class") if isinstance(f, dict) else f
            failures.append(
                {"class": _shape_axis("failure", fc, notes, "failure")})
    else:
        notes.append("no failures array in model output")
        failures = [{"class": _PLACEHOLDER["failure"]}]
        problems.append({"location": "failures", "axis": "failure",
                         "raw": None})

    chain_order = " -> ".join(
        w["class"] for w in weaknesses if w["class"]) or "sTODO_AGENT-OUTPUT"
    return {
        "cve": cve,                       # identity is the requested CVE, not
                                          # whatever the model echoed
        "chain_order": chain_order,
        "weaknesses": weaknesses,
        "failures": failures,
        "coerce_notes": notes,
        "parse_problems": problems,
        "_source": f"model: {model or 'unspecified'} (vLLM /v1/completions)",
    }


if __name__ == "__main__":
    # tiny self-demo of the shaper on a malformed object
    bad = {"weaknesses": [{"step": 1, "class": "NOTACLASS",
                           "operation": "Verify", "is_final": True}],
           "failures": []}
    print(json.dumps(coerce_to_chain(bad, "CVE-0000-0000"), indent=2))
