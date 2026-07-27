#!/usr/bin/env python3
"""Evidence enrichment: fetch advisory text, advisory pages, and fix code,
app-side, at the beginning of a request, and package it for the model.

The model has no web access, so this module does the fetching it cannot, and
returns a prompt-ready EVIDENCE BUNDLE. It NEVER returns a BF chain or any
artifact that encodes the mapping answer, so enrichment cannot contaminate an
evaluation. The clean evidence for a CVE is the advisory description and
referenced advisory pages (what the flaw is) and the fix patch or source (what
check was missing or wrong).

Sources:
  - NVD 2.0 REST API: the advisory description and the reference URLs.
  - The CVE's own references: any advisory page a reference points at.
  - GitHub: a fix commit's patch, or a fixed file's raw source.

HOST POLICY (dynamic allowlist). The seed hosts in config.ALLOWED_HOSTS are
always allowed. In addition, when EVIDENCE_DYNAMIC_HOSTS is on, any host that
the CVE's own NVD record references is allowed FOR THAT CVE: the advisory
services mentioned by the CVE decide the allowlist, not a fixed list. The SSRF
guard still always applies: HTTPS only, no credentials in the URL, never an IP
literal in a private, loopback, link-local, or reserved range, and (when DNS
guarding is on) never a hostname that resolves only to such addresses.

LOGGING. Every outbound HTTP request and response is journey-logged through the
log callback: stage http_request (method, url, host, purpose, attempt) and
http_response (ok, status, bytes, elapsed_ms, from_cache). Secrets never reach
the log: the central journey mask covers keys and embedded values, and this
module additionally never logs header dicts.

PERSISTENCE (per-CVE bundle store). A bundle is fetched ONCE per CVE at the
beginning and persists in the in-process store for EVIDENCE_CACHE_TTL seconds,
so every model request-response for the same CVE (the initial call, the
prompt-only fallback retry, and any later calls in the same run, e.g. a
baseline loop) reuses the same fetched data without refetching.

Fault tolerance: per-fetch timeout; bounded retry with backoff on transient
failures (timeout, 429, 5xx); a size cap; a TTL cache under the bundle store;
typed FetchError. A failed fetch is best-effort: it is recorded in the bundle's
fetch_failures (which the prompt states to the model as a limitation) and
skipped, never raised, so enrichment can never block generation.
"""
import hashlib
import ipaddress
import json
import random
import re
import socket
import time
from urllib.parse import urlparse

import config


# ---- typed errors ------------------------------------------------------
class FetchError(Exception):
    reason = "fetch_error"


class FetchBlocked(FetchError):
    reason = "fetch_blocked"          # SSRF or disallowed URL


class FetchTimeout(FetchError):
    reason = "fetch_timeout"


class FetchHTTPError(FetchError):
    reason = "fetch_http_error"


class FetchUnavailable(FetchError):
    reason = "fetch_unavailable"


# ---- configuration (sourced from the central config module) ------------
ALLOWED_HOSTS = set(config.ALLOWED_HOSTS)      # seed hosts, always allowed
DYNAMIC_HOSTS_ENABLED = bool(getattr(config, "EVIDENCE_DYNAMIC_HOSTS", True))
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMEOUT = config.EVIDENCE_TIMEOUT
MAX_CHARS = config.EVIDENCE_MAX_CHARS
RETRIES = config.EVIDENCE_RETRIES
CACHE_TTL = config.EVIDENCE_CACHE_TTL
ADVISORY_PAGES = int(getattr(config, "EVIDENCE_ADVISORY_PAGES", 2))

# resolve hostnames and require a public address (SSRF via DNS). Tests that
# use fake hostnames with a mocked transport set this to False.
DNS_GUARD_ENABLED = True

# identifying User-Agent: NVD and several advisory services deprioritize or
# reject anonymous default-library agents; an identifying UA is the polite,
# standard practice for automated research clients.
DEFAULT_HEADERS = {"User-Agent": "cve2bf-evidence/1.0 (research; BF chain "
                                 "mapping; contact via deployment config)"}

_CACHE = {}    # url-level cache: key -> (expires_at, value)
_BUNDLES = {}  # per-CVE bundle store: cve -> (expires_at, bundle)


def clear_cache():
    _CACHE.clear()
    _BUNDLES.clear()


# ---- SSRF guard + dynamic host policy ----------------------------------
def _ip_forbidden(ip) -> bool:
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def is_allowed_url(url: str, extra_hosts=()) -> bool:
    """HTTPS only, no credentials in the URL, host on the seed allowlist OR on
    this CVE's dynamic (reference-derived) allowlist, and never an IP literal
    in a private, loopback, link-local, or reserved range."""
    try:
        u = urlparse(url)
    except Exception:
        return False
    if u.scheme != "https":
        return False
    if u.username or u.password:
        return False
    host = (u.hostname or "").lower()
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
        if _ip_forbidden(ip):
            return False
        # a bare public IP literal is allowed only if explicitly listed
        return host in ALLOWED_HOSTS or host in set(extra_hosts)
    except ValueError:
        pass  # a hostname, not an IP literal
    hosts = ALLOWED_HOSTS | {h.lower() for h in extra_hosts}
    return any(host == h or host.endswith("." + h) for h in hosts)


def _dns_guard(host: str) -> None:
    """Block hostnames that resolve to private/loopback/link-local addresses
    (SSRF via DNS). Resolution failure blocks: the fetch could not succeed
    anyway, and a fail-open guard is no guard."""
    if not DNS_GUARD_ENABLED:
        return
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise FetchBlocked(f"dns resolution failed for {host}: {exc}") from exc
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if _ip_forbidden(ip):
            raise FetchBlocked(f"{host} resolves to a forbidden address")


def hosts_of(urls) -> set:
    """The lowercase hostnames of a list of URLs (the dynamic allowlist)."""
    out = set()
    for u in urls or []:
        try:
            h = (urlparse(u).hostname or "").lower()
        except Exception:
            continue
        if h:
            out.add(h)
    return out


# ---- cache -------------------------------------------------------------
def _cache_get(key):
    hit = _CACHE.get(key)
    if hit and hit[0] > time.time():
        return hit[1]
    return None


def _cache_put(key, value, ttl=CACHE_TTL):
    _CACHE[key] = (time.time() + ttl, value)


# ---- transport: httpx if present, else urllib --------------------------
def _do_get(url: str, timeout: float, headers: dict) -> str:
    try:
        import httpx
    except ImportError:
        httpx = None
    if httpx is not None:
        try:
            r = httpx.get(url, timeout=timeout, headers=headers,
                          follow_redirects=True)
        except httpx.TimeoutException as exc:
            raise FetchTimeout(str(exc)) from exc
        except httpx.HTTPError as exc:
            raise FetchUnavailable(str(exc)) from exc
        if r.status_code != 200:
            err = FetchHTTPError(f"{r.status_code}: {r.text[:200]}")
            err.status = r.status_code
            ra = r.headers.get("Retry-After")
            if ra and str(ra).strip().isdigit():
                err.retry_after = float(ra)
            raise err
        return r.text
    import urllib.request
    import urllib.error
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as fh:
            return fh.read().decode("utf-8", errors="replace")
    except socket.timeout as exc:
        raise FetchTimeout(str(exc)) from exc
    except urllib.error.HTTPError as exc:
        err = FetchHTTPError(f"{exc.code}")
        err.status = exc.code
        ra = None
        try:
            ra = exc.headers.get("Retry-After") if exc.headers else None
        except Exception:
            ra = None
        if ra and str(ra).strip().isdigit():
            err.retry_after = float(ra)
        raise err
    except urllib.error.URLError as exc:
        raise FetchUnavailable(str(exc.reason)) from exc


def _http_get(url: str, timeout: float = DEFAULT_TIMEOUT,
              headers: dict = None, extra_hosts=(), log=None,
              purpose: str = "") -> str:
    """GET returning text: host policy + SSRF guard, then bounded retry with
    backoff on transient failures. Permanent failures (404, blocked) are not
    retried. Every attempt and its outcome is journey-logged through `log`
    (headers are never logged; the URL passes the central journey mask)."""
    def _log(stage, **kw):
        if log:
            try:
                log(stage, **kw)
            except Exception:
                pass

    host = ""
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        pass
    if not is_allowed_url(url, extra_hosts):
        _log("http_request", method="GET", url=url, host=host,
             purpose=purpose, attempt=0)
        _log("http_response", url=url, ok=False, status=None,
             reason="fetch_blocked", detail="host not allowed by policy")
        raise FetchBlocked(f"blocked url: {url}")
    _dns_guard(host)

    headers = dict(DEFAULT_HEADERS, **(headers or {}))
    last = None
    for attempt in range(RETRIES + 1):
        _log("http_request", method="GET", url=url, host=host,
             purpose=purpose, attempt=attempt,
             auth_present=bool(headers))
        t0 = time.perf_counter()
        try:
            text = _do_get(url, timeout, headers)
            _log("http_response", url=url, ok=True, status=200,
                 bytes=len(text.encode("utf-8", errors="replace")),
                 elapsed_ms=round((time.perf_counter() - t0) * 1000, 1),
                 sha256=hashlib.sha256(
                     text.encode("utf-8", errors="replace")).hexdigest(),
                 from_cache=False)
            return text
        except FetchError as exc:
            last = exc
            status = getattr(exc, "status", None)
            _log("http_response", url=url, ok=False, status=status,
                 reason=exc.reason, detail=str(exc)[:200],
                 elapsed_ms=round((time.perf_counter() - t0) * 1000, 1))
            transient = (isinstance(exc, (FetchTimeout, FetchUnavailable))
                         or status == 429
                         or (status is not None and 500 <= status < 600))
            if not transient or attempt == RETRIES:
                raise
            # exponential backoff with jitter; a 429 (rate limit, NVD in
            # particular) backs off harder, and a server-sent Retry-After
            # is honored when present, capped so one URL cannot stall a run
            base = (1.0 if status == 429 else 0.5) * (2 ** attempt)
            wait = max(base, float(getattr(exc, "retry_after", 0) or 0))
            wait = min(wait, 30.0) + random.uniform(0, 0.25)
            _log("http_backoff", url=url, attempt=attempt, status=status,
                 wait_s=round(wait, 2))
            time.sleep(wait)
    raise last  # unreachable


def _cap(text):
    if text and len(text) > MAX_CHARS:
        return text[:MAX_CHARS] + f"\n...[truncated at {MAX_CHARS} chars]"
    return text


_TAG_RE = re.compile(r"<(script|style)\b.*?</\1>", re.I | re.S)
_HTML_RE = re.compile(r"<[^>]+>")


def _html_to_text(html: str) -> str:
    """Crude, dependency-free HTML to text for advisory pages: drop script and
    style blocks, strip tags, unescape basics, collapse whitespace."""
    text = _TAG_RE.sub(" ", html or "")
    text = _HTML_RE.sub(" ", text)
    text = (text.replace("&amp;", "&").replace("&lt;", "<")
                .replace("&gt;", ">").replace("&quot;", '"')
                .replace("&#39;", "'").replace("&nbsp;", " "))
    return re.sub(r"\s+", " ", text).strip()


# ---- fetchers ----------------------------------------------------------
def fetch_nvd_advisory(cve: str, api_key: str = None,
                       timeout: float = DEFAULT_TIMEOUT, log=None) -> dict:
    """The NVD English description and reference URLs. Neutral: it describes
    the flaw, it does not give the BF chain."""
    key = f"nvd:{cve}"
    cached = _cache_get(key)
    if cached is not None:
        if log:
            log("http_response", url=f"{NVD_API}?cveId={cve}", ok=True,
                from_cache=True)
        return cached
    headers = {"apiKey": api_key} if api_key else {}
    body = _http_get(f"{NVD_API}?cveId={cve}", timeout=timeout,
                     headers=headers, log=log, purpose="nvd_advisory")
    try:
        data = json.loads(body)
        vulns = data.get("vulnerabilities") or []
        cve_obj = vulns[0]["cve"] if vulns else {}
        desc = ""
        for d in cve_obj.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        refs, refs_tagged = [], []
        for r in cve_obj.get("references", []):
            u = r.get("url")
            if not u:
                continue
            refs.append(u)
            refs_tagged.append({"url": u,
                                "tags": [str(x) for x in
                                         (r.get("tags") or [])]})
        out = {"advisory_text": _cap(desc), "references": refs[:20],
               "references_tagged": refs_tagged[:20]}
        # ---- optional NVD context enrichment (same response, no new fetch)
        if getattr(config, "EVIDENCE_INCLUDE_CWE", True):
            cwes = []
            for wk in cve_obj.get("weaknesses", []):
                for d in wk.get("description", []):
                    v = d.get("value")
                    if v and v.startswith("CWE-") and v not in cwes:
                        cwes.append(v)
            if cwes:
                out["cwe_mappings"] = cwes[:10]
        if getattr(config, "EVIDENCE_INCLUDE_CVSS", True):
            metrics = cve_obj.get("metrics") or {}
            for mkey in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30",
                         "cvssMetricV2"):
                arr = metrics.get(mkey) or []
                if arr:
                    cd = arr[0].get("cvssData") or {}
                    out["cvss"] = {
                        "version": cd.get("version"),
                        "baseScore": cd.get("baseScore"),
                        "baseSeverity": (cd.get("baseSeverity")
                                         or arr[0].get("baseSeverity")),
                        "vectorString": cd.get("vectorString"),
                    }
                    break
        if getattr(config, "EVIDENCE_INCLUDE_CPE", False):
            cpes = []
            for conf in cve_obj.get("configurations", []):
                for node in conf.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        c = m.get("criteria")
                        if c and c not in cpes:
                            cpes.append(c)
            if cpes:
                out["affected_products"] = cpes[:10]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise FetchUnavailable(f"nvd parse: {exc}") from exc
    _cache_put(key, out)
    return out


def _to_fetch_target(url: str):
    """Map a code-hosting URL to (fetch_url, evidence_kind).

    Recognized forms:
      - GitHub commit or pull request -> the same URL + ".patch"
      - GitHub blob -> the raw.githubusercontent.com source file
      - GitLab (any instance, e.g. gitlab.com, source.denx.de) commit or
        merge request, the "/-/commit/<sha>" path form -> + ".patch"
      - cgit (e.g. git.kernel.org) "/commit/?id=<sha>" -> "/patch/?id=<sha>"
    Any other URL returns (None, None) and is treated as an advisory page.
    The dynamic per-CVE host allowlist and the SSRF guard still gate every
    fetch, so recognizing a host here never widens what may be contacted."""
    if re.search(r"github\.com/.+/(commit|pull)/", url):
        base = url.split("#", 1)[0].rstrip("/")
        return base + ".patch", "patch_diff"
    m = re.match(r"https://github\.com/([^/]+)/([^/]+)/blob/(.+)", url)
    if m:
        owner, repo, rest = m.groups()
        rest = rest.split("#", 1)[0]
        return (f"https://raw.githubusercontent.com/{owner}/{repo}/{rest}",
                "source_file")
    if "raw.githubusercontent.com" in url:
        return url.split("#", 1)[0], "source_file"
    # GitLab path form, instance-agnostic: /-/commit/<sha> or /-/merge_requests/<n>
    if re.search(r"https://[^/]+/.+/-/(commit/[0-9a-fA-F]{6,40}"
                 r"|merge_requests/\d+)", url):
        base = url.split("#", 1)[0].rstrip("/")
        if not base.endswith(".patch"):
            base += ".patch"
        return base, "patch_diff"
    # cgit form: .../commit/?id=<sha> -> .../patch/?id=<sha>
    m = re.match(r"(https://[^?#]+/)commit/(\?id=[0-9a-fA-F]{6,40})", url)
    if m:
        return m.group(1) + "patch/" + m.group(2), "patch_diff"
    return None, None


def fetch_github_artifact(url: str, token: str = None,
                          timeout: float = DEFAULT_TIMEOUT,
                          extra_hosts=(), log=None) -> dict:
    """A fix commit's patch, or a fixed file's raw source, for one URL."""
    target, kind = _to_fetch_target(url)
    if not target:
        raise FetchUnavailable(f"unrecognized github url: {url}")
    key = f"gh:{target}"
    cached = _cache_get(key)
    if cached is not None:
        if log:
            log("http_response", url=target, ok=True, from_cache=True)
        return cached
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    text = _http_get(target, timeout=timeout, headers=headers,
                     extra_hosts=extra_hosts, log=log, purpose="fix_code")
    out = {kind: _cap(text)}
    _cache_put(key, out)
    return out


def fetch_advisory_page(url: str, timeout: float = DEFAULT_TIMEOUT,
                        extra_hosts=(), log=None) -> dict:
    """One referenced advisory page, reduced to plain text."""
    key = f"adv:{url}"
    cached = _cache_get(key)
    if cached is not None:
        if log:
            log("http_response", url=url, ok=True, from_cache=True)
        return cached
    body = _http_get(url, timeout=timeout, headers={},
                     extra_hosts=extra_hosts, log=log, purpose="advisory_page")
    out = {"url": url, "text": _cap(_html_to_text(body))}
    _cache_put(key, out)
    return out


# keys that encode the answer and must never reach the model
CONTAMINATING_KEYS = (
    "generated_description", "chain_links_raw", "definitions", "readable",
    "weaknesses", "failure", "failures", "chain", "chain_order",
    "answer_q1_source", "answer_q2_dossier_vs_corpus", "provenance_detail",
    "source_url",
)


def strip_contamination(evidence: dict) -> dict:
    """Defense in depth: remove any answer-encoding key from an evidence dict."""
    if not isinstance(evidence, dict):
        return evidence
    return {k: v for k, v in evidence.items() if k not in CONTAMINATING_KEYS}


# ---- orchestration: fetch-at-the-beginning bundle ----------------------
def _is_github(url: str) -> bool:
    h = ""
    try:
        h = (urlparse(url).hostname or "").lower()
    except Exception:
        pass
    return h in ("github.com", "raw.githubusercontent.com", "api.github.com")


def build_bundle(cve: str, base: dict = None, links=None, *, nvd_key=None,
                 gh_token=None, max_links=3, advisory_pages=ADVISORY_PAGES,
                 dynamic_hosts=DYNAMIC_HOSTS_ENABLED, log=None) -> dict:
    """Fetch everything up front and return the evidence bundle.

    Order: (1) the NVD advisory (description + references); (2) the dynamic
    host allowlist is derived from those references; (3) fix code from the
    catalogue links plus any GitHub-like references; (4) referenced advisory
    pages from non-GitHub references. Every failure is recorded in
    fetch_failures (never raised), which the prompt states to the model as an
    explicit limitation. The result passes strip_contamination."""
    out = dict(base) if isinstance(base, dict) else (
        {"description": base} if base else {})
    failures = []

    def _log(stage, **kw):
        if log:
            try:
                log(stage, **kw)
            except Exception:
                pass

    def _fail(source, url, exc):
        failures.append({"source": source, "url": url,
                         "reason": getattr(exc, "reason", "fetch_error"),
                         "detail": str(exc)[:200]})
        _log("evidence_fetch", source=source, url=url, ok=False,
             reason=getattr(exc, "reason", "fetch_error"),
             detail=str(exc)[:200])

    # 1) advisory description + references
    references = []
    try:
        adv = fetch_nvd_advisory(cve, api_key=nvd_key, log=log)
        out.update(adv)
        references = adv.get("references") or []
        _log("evidence_fetch", source="nvd", ok=True,
             chars=len(adv.get("advisory_text") or ""),
             n_references=len(references))
    except FetchError as exc:
        _fail("nvd", f"{NVD_API}?cveId={cve}", exc)

    # 2) the CVE's own references define the dynamic allowlist
    extra_hosts = hosts_of(references) if dynamic_hosts else set()
    _log("evidence_hosts", seed_hosts=sorted(ALLOWED_HOSTS),
         dynamic_enabled=bool(dynamic_hosts),
         dynamic_hosts=sorted(extra_hosts))

    # tags per reference URL (empty when the NVD record carries none)
    tags_by_url = {r.get("url"): (r.get("tags") or [])
                   for r in (out.get("references_tagged") or [])
                   if isinstance(r, dict)}

    def _is_code_ref(u):
        return _is_github(u) or _to_fetch_target(u)[0] is not None

    # 3) fix code: catalogue links first, then code-hosting references
    # (GitHub, any GitLab instance, cgit), Patch-tagged references first
    code_refs = sorted((r for r in references if _is_code_ref(r)),
                       key=lambda u: 0 if "Patch" in tags_by_url.get(u, [])
                       else 1)
    code_urls, seen = [], set()
    for u in list(links or []) + code_refs:
        if isinstance(u, str) and u not in seen:
            seen.add(u)
            code_urls.append(u)
    for url in code_urls[:max_links]:
        try:
            art = fetch_github_artifact(url, token=gh_token,
                                        extra_hosts=extra_hosts, log=log)
            for k, v in art.items():
                if k in out and isinstance(out[k], str):
                    out[k] = [out[k], v]
                elif k in out and isinstance(out[k], list):
                    out[k].append(v)
                else:
                    out[k] = v
            _log("evidence_fetch", source="github", url=url, ok=True,
                 kind=list(art.keys()))
        except FetchError as exc:
            _fail("github", url, exc)

    # 4) referenced advisory pages: the non-code references, prioritized by
    # the NVD reference tags (a Vendor Advisory outranks a Patch pointer,
    # which outranks a Third Party Advisory, which outranks an untagged or
    # exploit-only link); ties keep NVD order. This spends the small
    # advisory-page budget on the richest sources instead of raw list order.
    def _adv_rank(u):
        ts = tags_by_url.get(u, [])
        if "Vendor Advisory" in ts:
            return 0
        if "Patch" in ts:
            return 1
        if "Mitigation" in ts or "Release Notes" in ts:
            return 2
        if "Third Party Advisory" in ts:
            return 3
        if "Exploit" in ts:
            return 4
        return 5

    pages = []
    adv_refs = sorted((r for r in references if not _is_code_ref(r)),
                      key=_adv_rank)
    for url in adv_refs[:advisory_pages]:
        try:
            page = fetch_advisory_page(url, extra_hosts=extra_hosts, log=log)
            if page.get("text"):
                pages.append(page)
            _log("evidence_fetch", source="advisory_page", url=url, ok=True,
                 chars=len(page.get("text") or ""))
        except FetchError as exc:
            _fail("advisory_page", url, exc)
    if pages:
        out["advisory_pages"] = pages

    if failures:
        out["fetch_failures"] = failures
    return strip_contamination(out)


def get_bundle(cve: str, base: dict = None, links=None, *, nvd_key=None,
               gh_token=None, max_links=3, advisory_pages=ADVISORY_PAGES,
               dynamic_hosts=DYNAMIC_HOSTS_ENABLED, log=None):
    """The per-CVE persistent bundle: fetched once at the beginning, then
    reused for every model request-response for the same CVE until it expires
    (EVIDENCE_CACHE_TTL). Returns (bundle, from_store)."""
    hit = _BUNDLES.get(cve)
    if hit and hit[0] > time.time():
        return hit[1], True
    bundle = build_bundle(cve, base, links, nvd_key=nvd_key,
                          gh_token=gh_token, max_links=max_links,
                          advisory_pages=advisory_pages,
                          dynamic_hosts=dynamic_hosts, log=log)
    _BUNDLES[cve] = (time.time() + CACHE_TTL, bundle)
    return bundle, False


def release_bundle(cve: str) -> None:
    """Drop a CVE's persisted bundle explicitly (the TTL otherwise governs)."""
    _BUNDLES.pop(cve, None)


# backward-compatible wrapper (older call sites and tests)
def enrich(base: dict, cve: str, links=None, *, fetch_nvd=True, nvd_key=None,
           gh_token=None, max_links=3, log=None) -> dict:
    """Compatibility shim over build_bundle. fetch_nvd=False skips all
    fetching and only strips contamination."""
    if not fetch_nvd:
        out = dict(base) if isinstance(base, dict) else (
            {"description": base} if base else {})
        return strip_contamination(out)
    return build_bundle(cve, base, links, nvd_key=nvd_key, gh_token=gh_token,
                        max_links=max_links, log=log)
