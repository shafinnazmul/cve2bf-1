#!/usr/bin/env python3
"""Centralized configuration.

Every tunable setting has a built-in default, is overridable by bundled config
files, is overridable again by user config files, and is overridable last by an
environment variable.

Precedence, highest wins:
    1. environment variable (for ops and secrets)
    2. external (user) config directory:   ~/.cve2bf/*.toml
    3. internal (bundled) config directory: <codebase>/configs/*.toml
    4. built-in default (below)

The merge is per key. A key present in the external directory overwrites the
same key from the internal directory; a key absent externally keeps its internal
value; a key absent from both files falls back to the built-in default. Within a
directory every *.toml file is merged in sorted name order, so a directory may
hold one config.toml or several files.

Directories (each overridable by an environment variable):
    internal  <codebase>/configs   (or CVE2BF_CONFIG_DIR_INTERNAL)
    external  ~/.cve2bf            (or CVE2BF_CONFIG_DIR)

Settings are read once, at import, so every launch and every uvicorn --reload
(which restarts the process) re-reads them. TOML parsing needs Python 3.11+
(stdlib tomllib) or 'pip install tomli'; without a parser the files are skipped
and defaults plus environment overrides apply. GET /config reports what was read.

The default's type drives coercion: a boolean default coerces "1"/"true"/"yes"
to True, an int default coerces to int, a list default splits a comma-separated
string, and so on.
"""
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent

# name -> (environment variable, default value). The default's type is the
# coercion target for file and environment values.
_SETTINGS = {
    # model endpoint (vLLM /v1/completions)
    "LLM_BASE_URL":           ("LLM_BASE_URL", "http://10.116.34.124:8117/v1"),
    "LLM_MODEL":              ("LLM_MODEL", "qwen3_235b_a22b"),
    "LLM_TIMEOUT":            ("LLM_TIMEOUT", 120.0),
    "LLM_MAX_TOKENS":         ("LLM_MAX_TOKENS", 1024),
    "LLM_EXEMPLARS":          ("LLM_EXEMPLARS", 1),
    # generation policy
    "LLM_CONSTRAINED":        ("LLM_CONSTRAINED", True),
    # anti-repetition sampling penalties, passed through to vLLM. The
    # defaults are neutral (no effect), so the request is unchanged
    # unless set. repetition_penalty > 1 (for example 1.1) is the usual
    # fix for a greedy model that falls into a repetition loop.
    "LLM_REPETITION_PENALTY": ("LLM_REPETITION_PENALTY", 1.0),
    "LLM_FREQUENCY_PENALTY":  ("LLM_FREQUENCY_PENALTY", 0.0),
    "LLM_PRESENCE_PENALTY":   ("LLM_PRESENCE_PENALTY", 0.0),
    # transport: "completions" (raw text prompt, current measured behavior)
    # or "chat" (/v1/chat/completions with the model's chat template; the
    # recommended experiment for instruct-tuned models such as
    # Qwen3-235B-A22B-Instruct-2507). Both honor LLM_CONSTRAINED.
    "LLM_API_MODE":           ("LLM_API_MODE", "completions"),
    "LLM_CLEAN_EVIDENCE":     ("LLM_CLEAN_EVIDENCE", True),
    # evidence fetching (on: fetched at the beginning of each request)
    "EVIDENCE_FETCH_ENABLED": ("EVIDENCE_FETCH_ENABLED", True),
    # allow hosts referenced by the CVE's own advisory links (per-CVE dynamic
    # allowlist), in addition to the seed ALLOWED_HOSTS below
    "EVIDENCE_DYNAMIC_HOSTS": ("EVIDENCE_DYNAMIC_HOSTS", True),
    # how many referenced advisory pages to fetch per CVE
    "EVIDENCE_ADVISORY_PAGES": ("EVIDENCE_ADVISORY_PAGES", 2),
    "EVIDENCE_MAX_LINKS":     ("EVIDENCE_MAX_LINKS", 3),
    "EVIDENCE_TIMEOUT":       ("EVIDENCE_TIMEOUT", 20.0),
    "EVIDENCE_MAX_CHARS":     ("EVIDENCE_MAX_CHARS", 8000),
    "EVIDENCE_RETRIES":       ("EVIDENCE_RETRIES", 2),
    "EVIDENCE_CACHE_TTL":     ("EVIDENCE_CACHE_TTL", 3600.0),
    "ALLOWED_HOSTS":          ("ALLOWED_HOSTS", [
        "services.nvd.nist.gov", "nvd.nist.gov", "github.com",
        "api.github.com", "raw.githubusercontent.com"]),
    # secrets (prefer setting these as environment variables)
    "NVD_API_KEY":            ("NVD_API_KEY", ""),
    "GITHUB_TOKEN":           ("GITHUB_TOKEN", ""),
    # NVD context enrichment (all from the same NVD response, no extra fetch)
    "EVIDENCE_INCLUDE_CWE":   ("EVIDENCE_INCLUDE_CWE", True),
    "EVIDENCE_INCLUDE_CVSS":  ("EVIDENCE_INCLUDE_CVSS", True),
    "EVIDENCE_INCLUDE_CPE":   ("EVIDENCE_INCLUDE_CPE", False),
    # MAP-DIAGNOSIS-REPORT (one markdown file per completed mapping)
    "DIAGNOSIS_REPORT_ENABLED": ("DIAGNOSIS_REPORT_ENABLED", True),
    "DIAGNOSIS_DIR":          ("DIAGNOSIS_DIR", "results/diagnosis"),
    # feedback gate: resend mismatch locations to the model until match
    "FEEDBACK_GATE_ENABLED":  ("FEEDBACK_GATE_ENABLED", False),
    "FEEDBACK_MAX_ROUNDS":    ("FEEDBACK_MAX_ROUNDS", 3),
    # also fire the feedback gate on any verifier-rejected chain, even when
    # the CVE has no reference chain (violations are sent as locations)
    "FEEDBACK_ON_VIOLATION":  ("FEEDBACK_ON_VIOLATION", True),
    # prior attempts included in a feedback prompt (0 = no cap)
    "FEEDBACK_HISTORY_ROUNDS": ("FEEDBACK_HISTORY_ROUNDS", 3),
    # operator console echo of per-round progress (never sent to the model)
    "CONSOLE_ROUND_ECHO":     ("CONSOLE_ROUND_ECHO", True),
    # hard evidence requirements: when true, the model is NOT called for a
    # CVE whose evidence lacks the buggy code (patch_diff) or the fixed code
    # (patch_diff or source_file); the request is recorded as skipped.
    # Defaults false: a missing patch is stated to the model as a limitation
    # instead of dropping the CVE from the run.
    "LLM_REQUIRE_CODE_WITH_BUG": ("LLM_REQUIRE_CODE_WITH_BUG", False),
    "LLM_REQUIRE_CODE_FIXED":    ("LLM_REQUIRE_CODE_FIXED", False),
    # exemplar pool by chain provenance status;
    # all false = legacy behavior (LLM_EXEMPLARS status-blind exemplars)
    "EXEMPLARS_SEND_VERIFIED":     ("EXEMPLARS_SEND_VERIFIED", False),
    "EXEMPLARS_SEND_PROVISIONAL":  ("EXEMPLARS_SEND_PROVISIONAL", False),
    "EXEMPLARS_SEND_SME_APPROVED": ("EXEMPLARS_SEND_SME_APPROVED", False),
    "CATALOGUE_STATUS_FIELD": ("CATALOGUE_STATUS_FIELD", "chain_status"),
    # prompt budget and exemplar chunking across multiple requests
    "PROMPT_CHAR_BUDGET":     ("PROMPT_CHAR_BUDGET", 400000),
    "EXEMPLARS_MAX_PER_REQUEST": ("EXEMPLARS_MAX_PER_REQUEST", 0),
    # strict verifier mode (additional SP 800-231 grounded rejections)
    "VERIFY_STRICT":          ("VERIFY_STRICT", True),
    # baseline run size (0 = all catalogue CVEs)
    "BASELINE_MAX_CVES":      ("BASELINE_MAX_CVES", 0),
    # paths (relative values are resolved against this module's directory)
    "CATALOGUE_PATH":         ("CATALOGUE_PATH",
                               "rdf_out/CATALOGUE_42_unified_cve2bf.json"),
    "RDF_DIR":                ("RDF_DIR", "rdf_out"),
    "LOG_DIR":                ("LOG_DIR", "logs"),
    "RESULTS_DIR":            ("RESULTS_DIR", "results"),
    "REJECT_LOG":             ("REJECT_LOG", "generation_reject_log.jsonl"),
    # per-CVE candidate-slots generation (slot_generation.py, slots_api.py)
    "SLOTS_OUTPUT_DIR":       ("SLOTS_OUTPUT_DIR", "slots_out"),
    "SLOTS_CORPUS_DIR":       ("SLOTS_CORPUS_DIR", "~/.cve2bf/cves"),
    "SLOTS_FETCH_TIMEOUT":    ("SLOTS_FETCH_TIMEOUT", 20.0),
    # BF-chain generation from candidate-slots documents (chain_generation.py)
    "CHAINS_OUTPUT_DIR":      ("CHAINS_OUTPUT_DIR", "chains_out"),
    # evidence-based chains (evidence_chain.py): the second chain path
    "EVIDENCE_CHAINS_OUTPUT_DIR": ("EVIDENCE_CHAINS_OUTPUT_DIR",
                                   "evidence_chains_out"),
    # LLM slot filling (slot_filling.py, fill_api.py)
    "FILL_OUTPUT_DIR":        ("FILL_OUTPUT_DIR", "slots_filled"),
    # include the fetched advisory-and-code evidence bundle in the fill and
    # chain prompts (each false reproduces that feature's earlier
    # record-metadata-only condition; see evidence_context.py)
    "FILL_USE_EVIDENCE":      ("FILL_USE_EVIDENCE", True),
    "CHAIN_USE_EVIDENCE":     ("CHAIN_USE_EVIDENCE", True),
    # interface audience: ADMIN shows run ids, content hashes, and timestamps
    # in the web pages; USER hides them (they carry no meaning for a normal
    # user). Default ADMIN preserves the existing behavior.
    "RUN_MODE":               ("RUN_MODE", "ADMIN"),
    # --- USER-role disclosure gates ------------------------------------
    # Each key controls one implementation-revealing element of the web
    # interface. The gates apply to RUN_MODE = USER only: under ADMIN every
    # element renders regardless, because an administrator is entitled to the
    # internals. Every default is True, so the shipped interface is unchanged
    # and an operator opts out per element rather than opting in.
    "UI_SHOW_STEP_QUERY":     ("UI_SHOW_STEP_QUERY", True),
    "UI_SHOW_STEP_MODE":      ("UI_SHOW_STEP_MODE", True),
    "UI_SHOW_STEP_LAYER":     ("UI_SHOW_STEP_LAYER", True),
    "UI_SHOW_SESSION_ID":     ("UI_SHOW_SESSION_ID", True),
    "UI_SHOW_EVIDENCE_DETAILS": ("UI_SHOW_EVIDENCE_DETAILS", True),
    "UI_SHOW_STOPPING_POINT": ("UI_SHOW_STOPPING_POINT", True),
    # --- navigation menu visibility ------------------------------------
    # One key per menu entry, read by the single navigation builder, so a
    # hidden entry disappears from every page at once. Defaults are True.
    "NAV_SHOW_HOME":          ("NAV_SHOW_HOME", True),
    "NAV_SHOW_SLOTS":         ("NAV_SHOW_SLOTS", True),
    "NAV_SHOW_FILL":          ("NAV_SHOW_FILL", True),
    "NAV_SHOW_CHAINS":        ("NAV_SHOW_CHAINS", True),
    "NAV_SHOW_EMPIRICAL":     ("NAV_SHOW_EMPIRICAL", True),
    "NAV_SHOW_MANUAL":        ("NAV_SHOW_MANUAL", True),
    "NAV_SHOW_GLOSSARY":      ("NAV_SHOW_GLOSSARY", True),
    "NAV_SHOW_DOCS":          ("NAV_SHOW_DOCS", True),
    "NAV_SHOW_NOTATION":      ("NAV_SHOW_NOTATION", True),
    "FILL_TEMPERATURE":       ("FILL_TEMPERATURE", 0.0),
    "FILL_MAX_TOKENS":        ("FILL_MAX_TOKENS", 2048),
    "CHAIN_GEN_TEMPERATURE":  ("CHAIN_GEN_TEMPERATURE", 0.0),
}

_PATH_KEYS = {"CATALOGUE_PATH", "RDF_DIR", "LOG_DIR", "RESULTS_DIR",
              "REJECT_LOG", "DIAGNOSIS_DIR", "SLOTS_OUTPUT_DIR",
              "CHAINS_OUTPUT_DIR", "FILL_OUTPUT_DIR",
              "EVIDENCE_CHAINS_OUTPUT_DIR"}

# internal (bundled) defaults dir, then external (user) overrides dir
INTERNAL_CONFIG_DIR = Path(
    os.environ.get("CVE2BF_CONFIG_DIR_INTERNAL", str(HERE / "configs")))
EXTERNAL_CONFIG_DIR = Path(
    os.environ.get("CVE2BF_CONFIG_DIR", str(Path.home() / ".cve2bf")))

# records, per tier, which files were read; surfaced by as_dict() and startup log
FILE_STATUS = {"internal": "not read", "external": "not read"}


def _toml_parser():
    try:
        import tomllib as _t
        return _t
    except ImportError:
        try:
            import tomli as _t
            return _t
        except ImportError:
            return None


def _load_dir(directory: Path, tier: str) -> dict:
    """Merge every *.toml in `directory`, sorted by name (later files win).
    Record what happened in FILE_STATUS[tier]. Never raises."""
    if not directory.exists():
        FILE_STATUS[tier] = f"dir not found: {directory}"
        return {}
    files = sorted(directory.glob("*.toml"))
    if not files:
        FILE_STATUS[tier] = f"no .toml files in {directory}"
        return {}
    parser = _toml_parser()
    if parser is None:
        FILE_STATUS[tier] = ("no TOML parser (needs Python 3.11+ or "
                             "'pip install tomli')")
        return {}
    merged, loaded = {}, []
    for f in files:
        try:
            with open(f, "rb") as fh:
                merged.update(parser.load(fh))
            loaded.append(f.name)
        except Exception as exc:  # noqa: BLE001
            loaded.append(f"{f.name} (parse error, ignored: {exc})")
    FILE_STATUS[tier] = ", ".join(loaded)
    return merged


def _coerce(value, default):
    if isinstance(default, bool):
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if isinstance(default, int) and not isinstance(default, bool):
        try:
            return int(value)
        except (TypeError, ValueError):
            return default
    if isinstance(default, float):
        try:
            return float(value)
        except (TypeError, ValueError):
            return default
    if isinstance(default, list):
        if isinstance(value, list):
            return value
        return [v.strip() for v in str(value).split(",") if v.strip()]
    return str(value)


# internal first (base), external second (per-key override)
_internal = _load_dir(INTERNAL_CONFIG_DIR, "internal")
_external = _load_dir(EXTERNAL_CONFIG_DIR, "external")

_resolved = {}
for _name, (_env, _default) in _SETTINGS.items():
    if _env in os.environ:            # 1) environment wins
        _raw = os.environ[_env]
    elif _name in _external:          # 2) external (user) config
        _raw = _external[_name]
    elif _name in _internal:          # 3) internal (bundled) config
        _raw = _internal[_name]
    else:                             # 4) built-in default
        _raw = _default
    _resolved[_name] = _coerce(_raw, _default)

def _to_native_path(_value):
    """Make a user-supplied path OS-native so it resolves on any platform.

    Two normalizations, both safe cross-platform:
      1. expand a leading ~ to the user's home directory;
      2. on Windows only, translate an MSYS / Git-Bash / Cygwin drive path
         that native Python cannot resolve. Git-Bash writes C:\\foo as
         /c/foo, and Python on Windows reads that leading / as the current
         drive root (looking for C:\\c\\foo), so the local file is never
         found and callers silently fall back to any remote source. The
         translation /c/foo -> C:\\foo (and /cygdrive/c/foo -> C:\\foo)
         fixes that. On POSIX, /c/foo is a real absolute path, so the
         translation is skipped and the value is returned unchanged.
    """
    if not _value:
        return _value
    _p = os.path.expanduser(_value)
    if os.name == "nt":
        import re as _re_path
        _m = (_re_path.fullmatch(r"/cygdrive/([A-Za-z])(/.*)?", _p)
              or _re_path.fullmatch(r"/([A-Za-z])(/.*)?", _p))
        if _m:
            _drive = _m.group(1).upper()
            _rest = (_m.group(2) or "").replace("/", "\\").lstrip("\\")
            _p = f"{_drive}:\\" + _rest
    return _p


# resolve relative paths against this module's directory, after making each
# path OS-native (expand ~, translate MSYS/Git-Bash drive paths on Windows)
for _name in _PATH_KEYS:
    _p = Path(_to_native_path(_resolved[_name]))
    _resolved[_name] = str(_p if _p.is_absolute() else HERE / _p)

# the CVE corpus dir is not HERE-anchored (it is an external location), but it
# still needs the same OS-native normalization; empty stays empty so it keeps
# meaning "no local corpus, use the remote mirror"
if _resolved.get("SLOTS_CORPUS_DIR"):
    _resolved["SLOTS_CORPUS_DIR"] = _to_native_path(_resolved["SLOTS_CORPUS_DIR"])

# publish as module attributes
globals().update(_resolved)

# empty-string secrets become None, which is what the callers expect
NVD_API_KEY = _resolved["NVD_API_KEY"] or None
GITHUB_TOKEN = _resolved["GITHUB_TOKEN"] or None


def as_dict() -> dict:
    """The effective configuration, with secrets redacted, for logging and the
    /config endpoint. Redaction is by key pattern (token, secret, password,
    authorization, api key, in any casing), not a fixed key list, so a future
    secret setting is masked automatically."""
    import re as _re
    _secret = _re.compile(
        r"token|secret|passwd|password|authorization|api[_-]?key|apikey",
        _re.I)
    d = dict(_resolved)
    for k in list(d):
        if _secret.search(k) and d.get(k):
            d[k] = "***masked***"
    d["_internal_config_dir"] = str(INTERNAL_CONFIG_DIR)
    d["_external_config_dir"] = str(EXTERNAL_CONFIG_DIR)
    d["_config_files_internal"] = FILE_STATUS["internal"]
    d["_config_files_external"] = FILE_STATUS["external"]
    return d
