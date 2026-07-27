#!/usr/bin/env python3
"""Structured journey logging for the generate pipeline, with secret masking.

One JSON line per stage of a request's full journey: route entry, evidence
resolution (including every outbound HTTP request and response to NVD, GitHub,
and any advisory host), exemplar selection, prompt build, model request, model
response, coercion, gate, retry, and decision. Every field needed to
reconstruct what was sent and what came back is recorded.

MASKING (security stipulation): every event is passed through mask() before it
is written, so no secret can reach the log from any call site. Masking is
central and unconditional:
  - any field whose KEY looks secret (token, secret, password, authorization,
    api key, in any casing or separator) is replaced with ***masked***;
  - any STRING VALUE containing a configured secret (NVD_API_KEY, GITHUB_TOKEN)
    has that substring replaced with ***masked***;
  - bearer credentials ("Bearer <...>") and apiKey=/token=/access_token=
    query parameters inside URLs are masked by pattern, so a secret is masked
    even where it appears embedded in a URL or header string.

Logs roll two ways at once:
  - Per session: RUN_ID is fixed at process startup. Every uvicorn start or
    --reload spawns a new process and therefore a new RUN_ID and a new file.
  - Per day: the file name carries the current date, computed at write time, so
    a long-running process that crosses midnight rolls to a new file on its own.

File name: logs/journey-YYYYMMDD-<run_id>.jsonl (directory set by LOG_DIR).

Logging never raises. Any failure is swallowed so it cannot break a request.
"""
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import config

LOG_DIR = Path(config.LOG_DIR)
# a stable id for this process (this uvicorn run); overridable for tests
RUN_ID = os.environ.get("RUN_ID") or uuid.uuid4().hex[:8]

MASK = "***masked***"

# key names that indicate a secret, in any casing/separator
_SECRET_KEY_RE = re.compile(
    r"token|secret|passwd|password|authorization|api[_-]?key|apikey", re.I)

# secret-looking material embedded in strings (URLs, headers)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[^\s'\"]+")
_QPARAM_RE = re.compile(
    r"(?i)\b(apikey|api_key|token|access_token|key)=([^&\s'\"]+)")


def _secret_values():
    """The configured secret values, longest first so overlapping substrings
    mask cleanly. Read live (not cached) so tests can vary config."""
    vals = []
    for name in ("NVD_API_KEY", "GITHUB_TOKEN"):
        v = getattr(config, name, None)
        if v and len(str(v)) >= 4:
            vals.append(str(v))
    return sorted(vals, key=len, reverse=True)


def _mask_str(s: str) -> str:
    for v in _secret_values():
        if v in s:
            s = s.replace(v, MASK)
    s = _BEARER_RE.sub(f"Bearer {MASK}", s)
    s = _QPARAM_RE.sub(lambda m: f"{m.group(1)}={MASK}", s)
    return s


def mask(obj):
    """Recursively mask secrets in any JSON-shaped payload. Never raises."""
    try:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if _SECRET_KEY_RE.search(str(k)) and v not in (None, "", 0,
                                                               False):
                    out[k] = MASK
                else:
                    out[k] = mask(v)
            return out
        if isinstance(obj, (list, tuple)):
            return [mask(x) for x in obj]
        if isinstance(obj, str):
            return _mask_str(obj)
        return obj
    except Exception:
        return MASK  # if masking itself fails, never leak the raw value


def logfile() -> Path:
    """Current log file: per-day date plus the per-session run id."""
    day = datetime.now().strftime("%Y%m%d")
    return LOG_DIR / f"journey-{day}-{RUN_ID}.jsonl"


def new_request_id() -> str:
    """A short unique id correlating every event of one API request."""
    return uuid.uuid4().hex[:12]


def log_event(request_id, stage, **fields) -> None:
    """Append one journey event as a JSON line, secrets masked. Swallows all
    errors. Non-serializable values fall back to their string form
    (default=str), so a logging call can never raise on an odd payload."""
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "run_id": RUN_ID,
            "request_id": request_id,
            "stage": stage,
        }
        rec.update(mask(fields))
        with open(logfile(), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass
