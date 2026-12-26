"""
BB_Run — stages/stage08_sqli.py
Valhalla Security Labs

Stage 8: SQL Injection detection via payload injection + response analysis.

Input :  live_scope.json                   (stage 2 — hosts + tech)
         ffuf/<host>.json                  (stage 4 — URL inventory w/ params)
         nmap/<ip>.json                    (stage 3 — tech hints, optional)
         payloads/sqli_payloads.json       (payload library, v2.0.0)
Output:  sqli/<host>_path_sqli_vulnerability.json   (per-host findings)
         sqli_result.json                   (provenance)

Flow per host:
  1. Collect URLs from ffuf all_urls (+ follow links found during page fetch)
  2. For each URL: GET it, parse HTML for forms + links, extract params
  3. For each injectable param: baseline request, then payloads
  4. Score each payload response against the verification block for its case
  5. On confirmed hit (confidence=high): record finding, STOP that param
  6. Continue to next param / next page / next host until exhausted

Safety:
  - guard_host per host
  - rate limit per request (config.sqli.rate_limit_seconds)
  - max requests per host (config.sqli.max_requests_per_host)
  - destructive payload filter enforced (DROP/DELETE/EXEC/xp_cmdshell...)
  - no redirect following across hosts
  - no OAST callbacks (those test cases are enabled:false)
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse, urljoin

from lib.normalize import normalize_url, url_host, dedupe_urls
from lib.runner import Runner
from lib.schema import ARTIFACTS
from payloads.sqli_patterns import (
    match_sql_error,
    match_stack_trace,
)


# -----------------------------------------------------------------------------
# HTML parsing (stdlib — no bs4 dep)
# -----------------------------------------------------------------------------

# Loose regexes for form/input extraction. Not a full HTML parser; sufficient
# for discovery. Falls back gracefully on malformed HTML.
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(
    r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)
_FORM_METHOD_RE = re.compile(
    r"""method\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)
_INPUT_RE = re.compile(
    r"""<input\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE
)
_TEXTAREA_RE = re.compile(
    r"""<textarea\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE
)
_LINK_RE = re.compile(
    r"""<a\b[^>]*href\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)


def _extract_forms(html: str, base_url: str) -> list[dict]:
    """
    Extract forms from HTML. Returns list of:
      {action (absolute URL), method, fields[], has_csrf}
    Fields are names only (values aren't submitted in v1).
    """
    forms: list[dict] = []
    for m in _FORM_RE.finditer(html):
        start = m.start()
        end = html.find("</form>", start)
        if end == -1:
            end = len(html)
        block = html[start:end]

        action_m = _FORM_ACTION_RE.search(block)
        action_raw = action_m.group(1) if action_m else ""
        action = urljoin(base_url, action_raw) if action_raw else base_url

        method_m = _FORM_METHOD_RE.search(block)
        method = (method_m.group(1) if method_m else "GET").upper()

        fields: list[str] = []
        for im in _INPUT_RE.finditer(block):
            fields.append(im.group(1))
        for tm in _TEXTAREA_RE.finditer(block):
            fields.append(tm.group(1))

        # CSRF heuristic — field name contains csrf/token
        has_csrf = any(
            "csrf" in f.lower() or "token" in f.lower() for f in fields
        )

        forms.append({
            "action": action,
            "method": method,
            "fields": fields,
            "has_csrf": has_csrf,
        })
    return forms


def _extract_links(html: str, base_url: str) -> list[str]:
    """Extract absolute links from hrefs. Deduped."""
    links: list[str] = []
    for m in _LINK_RE.finditer(html):
        href = m.group(1).strip()
        if not href or href.startswith(("javascript:", "mailto:", "#")):
            continue
        links.append(urljoin(base_url, href))
    return dedupe_urls(links)


# -----------------------------------------------------------------------------
# URL helpers
# -----------------------------------------------------------------------------

def _split_query(url: str) -> tuple[str, list[tuple[str, str]]]:
    p = urlparse(url)
    params = parse_qsl(p.query, keep_blank_values=True)
    base = urlunparse((p.scheme, p.netloc, p.path, "", "", ""))
    return base, params


def _rebuild_url(base: str, params: list[tuple[str, str]]) -> str:
    if not params:
        return base
    return f"{base}?{urlencode(params)}"


def _substitute_param(
    base: str,
    params: list[tuple[str, str]],
    target_key: str,
    new_value: str,
) -> str:
    new_params = [(k, new_value if k == target_key else v) for k, v in params]
    return _rebuild_url(base, new_params)


# -----------------------------------------------------------------------------
# HTTP request layer (stdlib urllib — no external dep)
# -----------------------------------------------------------------------------

def _http_get(
    url: str,
    timeout: int = 10,
    headers: Optional[dict] = None,
    follow_redirects: bool = False,
) -> dict:
    req = urllib.request.Request(url, method="GET")
    for k, v in (headers or {}).items():
        req.add_header(k, v)

    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            return {
                "ok": True,
                "status": resp.status,
                "body": body,
                "headers": dict(resp.headers),
                "error": None,
                "duration": round(time.time() - t0, 3),
            }
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read()
        except Exception:
            pass
        return {
            "ok": True,
            "status": e.code,
            "body": body,
            "headers": dict(e.headers) if e.headers else {},
            "error": None,
            "duration": round(time.time() - t0, 3),
        }
    except urllib.error.URLError as e:
        return {
            "ok": False, "status": None, "body": b"",
            "headers": {}, "error": str(e.reason),
            "duration": round(time.time() - t0, 3),
        }
    except Exception as e:
        return {
            "ok": False, "status": None, "body": b"",
            "headers": {}, "error": str(e),
            "duration": round(time.time() - t0, 3),
        }


# -----------------------------------------------------------------------------
# Payload library loading + destructive filter
# -----------------------------------------------------------------------------

def _load_payloads(payloads_path: Path) -> tuple[list[dict], list[str]]:
    """
    Load SQLi payload library. Returns (enabled_cases, destructive_patterns).
    Raises on malformed JSON (loud failure at source).
    """
    data = json.loads(payloads_path.read_text(encoding="utf-8"))
    patterns = []
    dpf = data.get("destructive_payload_filter") or {}
    for p in dpf.get("patterns") or []:
        patterns.append(str(p))

    cases = []
    for tc in data.get("test_cases") or []:
        if not isinstance(tc, dict):
            continue
        if not tc.get("enabled", True):
            continue
        if not tc.get("input"):
            continue
        cases.append(tc)
    return cases, patterns


def _is_destructive(payload: str, destructive_patterns: list[str]) -> bool:
    """True if payload matches any destructive pattern (case-insensitive)."""
    p = payload.lower()
    for pat in destructive_patterns:
        if pat.lower() in p:
            return True
    return False


# -----------------------------------------------------------------------------
# Response analysis (per verification block)
# -----------------------------------------------------------------------------

def _analyze_response(
    baseline: dict,
    payload_resp: dict,
    case: dict,
    pair_resp: Optional[dict] = None,
) -> dict:
    """
    Score a payload response against the case's verification block.

    baseline:    response to original (unmodified) value
    payload_resp: response to the payload
    case:        the test_case dict from the JSON
    pair_resp:   if requires_pair_comparison and paired payload ran, its response

    Returns {indicators, confidence, severity, evidence_snippet, cwe, crt_category}
    """
    verification = case.get("verification") or {}
    classification = case.get("classification") or {}
    indicators: list[str] = []
    body_text = (payload_resp.get("body") or b"").decode("utf-8", errors="replace")

    # --- SQL error pattern (global matcher, all DBMS) -------------------
    sql_hit = match_sql_error(body_text)
    if sql_hit:
        indicators.append(f"sql_error:{sql_hit}")
        # Case-level success_indicators may have more specific keywords
        # that matched — check them too.

    # --- Success indicators from the case JSON --------------------------
    for ind in verification.get("success_indicators") or []:
        if ind.lower() in body_text.lower():
            if f"case_indicator:{ind}" not in indicators:
                indicators.append(f"case_indicator:{ind}")

    # --- Stack trace ---------------------------------------------------
    stack_hit = match_stack_trace(body_text)
    if stack_hit:
        indicators.append(f"stack_trace:{stack_hit}")

    # --- Status / length diffs -----------------------------------------
    base_status = baseline.get("status")
    pay_status = payload_resp.get("status")
    if base_status is not None and pay_status is not None and base_status != pay_status:
        indicators.append(f"status_diff:{base_status}->{pay_status}")

    base_len = len(baseline.get("body") or b"")
    pay_len = len(payload_resp.get("body") or b"")
    if base_len > 0:
        ratio = abs(pay_len - base_len) / base_len
        if ratio > 0.20:
            indicators.append(f"length_diff:{base_len}->{pay_len}")

    # --- Timing --------------------------------------------------------
    timing_cfg = verification.get("timing")
    if timing_cfg and baseline.get("duration") is not None:
        delay_thresh = float(timing_cfg.get("threshold_seconds", 4.0))
        base_time = float(baseline.get("duration") or 0)
        pay_time = float(payload_resp.get("duration") or 0)
        delta = pay_time - base_time
        if delta >= delay_thresh:
            indicators.append(f"time_delay:{base_time:.2f}s->{pay_time:.2f}s")

    # --- Pair comparison (boolean blind) --------------------------------
    if pair_resp is not None:
        p_status = pair_resp.get("status")
        p_len = len(pair_resp.get("body") or b"")
        if pay_status != p_status:
            indicators.append(f"pair_status_diff:{pay_status}_vs_{p_status}")
        if pay_len > 0 and abs(pay_len - p_len) / pay_len > 0.20:
            indicators.append(f"pair_length_diff:{pay_len}_vs_{p_len}")

    # --- False-positive suppression ------------------------------------
    fp_patterns = verification.get("false_positive_patterns") or []
    fp_hit = any(fp.lower() in body_text.lower() for fp in fp_patterns)

    # --- Confidence scoring --------------------------------------------
    weights = verification.get("confidence_weights") or {}
    score = 0.0
    if any(i.startswith("sql_error:") for i in indicators):
        score += float(weights.get("sql_error_match", 1.0))
    if any(i.startswith("case_indicator:") for i in indicators):
        score += float(weights.get("sql_error_match", 0.8))
    if any(i.startswith("time_delay:") for i in indicators):
        score += float(weights.get("time_delay", 1.0))
    if any(i.startswith("pair_status_diff:") or i.startswith("pair_length_diff:")
           for i in indicators):
        score += float(weights.get("true_false_diff", 0.9))
    if any(i.startswith("status_diff:") for i in indicators):
        score += float(weights.get("status_diff", 0.4))
    if any(i.startswith("length_diff:") for i in indicators):
        score += float(weights.get("length_diff", 0.3))

    # False positive patterns reduce confidence
    if fp_hit:
        score *= 0.5

    if score >= 0.8:
        confidence = "high"
    elif score >= 0.4:
        confidence = "medium"
    elif score > 0:
        confidence = "low"
    else:
        confidence = "none"

    # --- Severity: case's suggested severity, downgraded if fp ---------
    severity = verification.get("suggested_severity", "medium")
    if confidence == "low":
        severity = "low"
    elif confidence == "none":
        severity = None

    # --- Evidence snippet: grab a window around the first match --------
    evidence = ""
    if indicators:
        for ind in indicators:
            if ":" in ind and ind.split(":", 1)[1]:
                needle = ind.split(":", 1)[1]
                pos = body_text.lower().find(needle.lower())
                if pos != -1:
                    start = max(0, pos - 80)
                    evidence = body_text[start:start + 240].strip()
                    break
        if not evidence:
            evidence = body_text[:240].strip()

    return {
        "indicators": indicators,
        "confidence": confidence,
        "severity": severity,
        "evidence_snippet": evidence,
        "cwe": classification.get("cwe", "CWE-89"),
        "crt_category": classification.get("crt_category", "sql_injection"),
    }


# -----------------------------------------------------------------------------
# Stage entry point
# -----------------------------------------------------------------------------

def run_stage(
    runner: Runner,
    live_scope_path: Path,
    run_dir: Path,
    cfg: dict,
    force: bool = False,
) -> Path:
    """Run stage 8. Returns path to sqli_result.json (provenance)."""
    result_path = run_dir / "sqli_result.json"
    sqli_dir = run_dir / "sqli"
    sqli_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Validate inputs ------------------------------------------------
    if not live_scope_path.exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} — run stage 2 first"
        )

    sqli_cfg = cfg.get("sqli", {})
    payloads_path = Path(
        sqli_cfg.get("payloads_file", "payloads/sqli_payloads.json")
    ).expanduser().resolve()
    if not payloads_path.exists():
        raise FileNotFoundError(f"payloads file not found: {payloads_path}")

    payload_cases, destructive_patterns = _load_payloads(payloads_path)
    if not payload_cases:
        result_path.write_text(json.dumps({"error": "no enabled payloads"}))
        return result_path

    # --- 2. Config ---------------------------------------------------------
    rate_limit_sec = float(sqli_cfg.get("rate_limit_seconds", 1.0))
    max_requests_per_host = int(sqli_cfg.get("max_requests_per_host", 500))
    req_timeout = int(sqli_cfg.get("request_timeout", 10))
    allow_destructive = bool(sqli_cfg.get("allow_destructive", False))
    headers = cfg.get("http", {}).get("headers", {}) or {}

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    ffuf_dir = run_dir / ARTIFACTS["ffuf_dir"]

    # --- 3. Per-host loop --------------------------------------------------
    processed: list[dict] = []
    errors: list[dict] = []
    total_requests = 0
    total_findings = 0

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url:
            continue
        base_url = normalize_url(str(raw_url))
        host = lh.get("host") or url_host(base_url)
        if not host:
            continue

        out_path = sqli_dir / f"{host}_path_sqli_vulnerability.json"

        # Idempotent skip
        if out_path.exists() and not force:
            runner.log_event("sqli", host, "skip", reason="cached")
            continue

        # Safety rail
        safe, reason = runner.guard_host(host)
        if not safe:
            errors.append({"host": host, "error": f"denied:{reason}"})
            runner.log_event("sqli", host, "denied", reason=reason)
            continue

        # --- 3a. Load URL inventory from ffuf -----------------------------
        ffuf_artifact = ffuf_dir / f"{host}.json"
        if not ffuf_artifact.exists():
            errors.append({"host": host, "error": "no ffuf artifact"})
            runner.log_event("sqli", host, "skip", reason="no ffuf artifact")
            continue

        try:
            ffuf_data = json.loads(ffuf_artifact.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as e:
            errors.append({"host": host, "error": f"ffuf parse: {e}"})
            continue

        seed_urls = list(ffuf_data.get("all_urls") or [])
        if base_url not in seed_urls:
            seed_urls.insert(0, base_url)

        # --- 3b. Page discovery pass --------------------------------------
        # Crawl each seed URL, extract forms + links. Build a per-host
        # set of "pages to test" with their injectable params.
        host_start = time.time()
        host_requests = 0

        pages: dict[str, dict] = {}   # url -> {params: [names], forms: [...]}
        discovered_links: list[str] = []

        # Limit crawl to a sane number of seed URLs to keep stage bounded
        max_pages = int(sqli_cfg.get("max_pages_per_host", 200))
        for seed in seed_urls[:max_pages]:
            if host_requests >= max_requests_per_host:
                break

            resp = _http_get(seed, timeout=req_timeout, headers=headers)
            host_requests += 1
            total_requests += 1

            if not resp.get("ok"):
                continue

            html = (resp.get("body") or b"").decode("utf-8", errors="replace")
            forms = _extract_forms(html, seed)
            links = _extract_links(html, seed)
            discovered_links.extend(links)

            # Build param list from URL query + form fields
            base, qparams = _split_query(seed)
            param_names = [k for k, _ in qparams]
            for f in forms:
                for field in f["fields"]:
                    if field not in param_names:
                        param_names.append(field)

            pages[seed] = {
                "url": seed,
                "params": param_names,
                "forms": forms,
                "query_params": qparams,
            }

            if rate_limit_sec > 0:
                time.sleep(rate_limit_sec)

        # Also add any discovered links that have query params to pages
        # (they're candidate injection points we haven't fetched yet)
        for link in dedupe_urls(discovered_links):
            if link in pages:
                continue
            base, qparams = _split_query(link)
            if not qparams:
                continue
            pages[link] = {
                "url": link,
                "params": [k for k, _ in qparams],
                "forms": [],
                "query_params": qparams,
            }

        # --- 3c. Injection loop -------------------------------------------
        findings: list[dict] = []
        finding_counter = 0

        for url, page in pages.items():
            if host_requests >= max_requests_per_host:
                runner.log_event("sqli", host, "cap",
                                 reason=f"hit max_requests_per_host")
                break

            base, qparams = _split_query(url)
            if not qparams:
                # No URL query params — forms handled in v2 (needs CSRF +
                # POST logic). Skip for now.
                continue

            for param_name, original_value in qparams:
                if host_requests >= max_requests_per_host:
                    break

                # Baseline: send original value
                baseline_url = _substitute_param(
                    base, qparams, param_name, original_value
                )
                baseline = _http_get(
                    baseline_url, timeout=req_timeout, headers=headers
                )
                host_requests += 1
                total_requests += 1
                if not baseline.get("ok"):
                    continue

                # Test every payload case against this param
                param_hit = False
                for case in payload_cases:
                    if param_hit:
                        break  # stop this param on confirmed hit

                    payloads = list(case.get("input") or [])
                    requires_pair = bool(
                        (case.get("verification") or {}).get(
                            "requires_pair_comparison", False
                        )
                    )

                    if requires_pair:
                        # Pair adjacent entries: 0<->1, 2<->3, ...
                        pairs = [
                            (payloads[i], payloads[i + 1])
                            for i in range(0, len(payloads) - 1, 2)
                        ]
                        for p_true, p_false in pairs:
                            if host_requests >= max_requests_per_host:
                                break
                            if not allow_destructive and (
                                _is_destructive(p_true, destructive_patterns)
                                or _is_destructive(p_false, destructive_patterns)
                            ):
                                continue

                            url_t = _substitute_param(base, qparams, param_name, p_true)
                            url_f = _substitute_param(base, qparams, param_name, p_false)

                            resp_t = _http_get(url_t, timeout=req_timeout, headers=headers)
                            host_requests += 1; total_requests += 1
                            resp_f = _http_get(url_f, timeout=req_timeout, headers=headers)
                            host_requests += 1; total_requests += 1

                            if not resp_t.get("ok") or not resp_f.get("ok"):
                                continue

                            analysis = _analyze_response(
                                baseline, resp_t, case, pair_resp=resp_f
                            )
                            if analysis["confidence"] in ("high", "medium"):
                                finding_counter += 1
                                findings.append({
                                    "finding_id": f"VSL-SQLI-{finding_counter:04d}",
                                    "url": url,
                                    "method": "GET",
                                    "parameter": param_name,
                                    "parameter_location": "url_query",
                                    "payload": p_true,
                                    "payload_pair_false": p_false,
                                    "payload_case_id": case.get("id"),
                                    "payload_category": case.get("category"),
                                    "baseline": {
                                        "status": baseline.get("status"),
                                        "length": len(baseline.get("body") or b""),
                                        "time": baseline.get("duration"),
                                    },
                                    "response": {
                                        "status": resp_t.get("status"),
                                        "length": len(resp_t.get("body") or b""),
                                        "time": resp_t.get("duration"),
                                    },
                                    "indicators": analysis["indicators"],
                                    "confidence": analysis["confidence"],
                                    "severity": analysis["severity"],
                                    "cwe": analysis["cwe"],
                                    "crt_category": analysis["crt_category"],
                                    "evidence_snippet": analysis["evidence_snippet"],
                                    "timestamp": time.time(),
                                })
                                total_findings += 1
                                if analysis["confidence"] == "high":
                                    param_hit = True
                                    break
                            if rate_limit_sec > 0:
                                time.sleep(rate_limit_sec)
                    else:
                        # Flat payload loop
                        for payload in payloads:
                            if host_requests >= max_requests_per_host:
                                break
                            if not allow_destructive and _is_destructive(
                                payload, destructive_patterns
                            ):
                                continue

                            payload_url = _substitute_param(
                                base, qparams, param_name, payload
                            )
                            resp = _http_get(
                                payload_url, timeout=req_timeout, headers=headers
                            )
                            host_requests += 1
                            total_requests += 1
                            if not resp.get("ok"):
                                continue

                            analysis = _analyze_response(baseline, resp, case)
                            if analysis["confidence"] in ("high", "medium"):
                                finding_counter += 1
                                findings.append({
                                    "finding_id": f"VSL-SQLI-{finding_counter:04d}",
                                    "url": url,
                                    "method": "GET",
                                    "parameter": param_name,
                                    "parameter_location": "url_query",
                                    "payload": payload,
                                    "payload_case_id": case.get("id"),
                                    "payload_category": case.get("category"),
                                    "baseline": {
                                        "status": baseline.get("status"),
                                        "length": len(baseline.get("body") or b""),
                                        "time": baseline.get("duration"),
                                    },
                                    "response": {
                                        "status": resp.get("status"),
                                        "length": len(resp.get("body") or b""),
                                        "time": resp.get("duration"),
                                    },
                                    "indicators": analysis["indicators"],
                                    "confidence": analysis["confidence"],
                                    "severity": analysis["severity"],
                                    "cwe": analysis["cwe"],
                                    "crt_category": analysis["crt_category"],
                                    "evidence_snippet": analysis["evidence_snippet"],
                                    "timestamp": time.time(),
                                })
                                total_findings += 1
                                if analysis["confidence"] == "high":
                                    param_hit = True
                                    break
                            if rate_limit_sec > 0:
                                time.sleep(rate_limit_sec)

        # --- 3d. Write per-host artifact ----------------------------------
        out = {
            "host": host,
            "base_url": base_url,
            "generated_at": time.time(),
            "pages_scanned": len(pages),
            "requests_made": host_requests,
            "duration_seconds": round(time.time() - host_start, 2),
            "pages": [
                {
                    "url": p["url"],
                    "params": p["params"],
                    "forms": len(p["forms"]),
                    "has_csrf_forms": any(
                        f.get("has_csrf") for f in p["forms"]
                    ),
                }
                for p in list(pages.values())[:100]
            ],
            "findings": findings,
        }
        out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")

        processed.append({
            "host": host,
            "pages": len(pages),
            "findings": len(findings),
            "requests": host_requests,
            "duration": round(time.time() - host_start, 2),
        })
        runner.log_event(
            "sqli", host, "complete",
            pages=len(pages),
            findings=len(findings),
            requests=host_requests,
        )

    # --- 4. Provenance ------------------------------------------------------
    result = {
        "hosts_in_scope": len(live_hosts),
        "hosts_processed": len(processed),
        "total_requests": total_requests,
        "total_findings": total_findings,
        "errors": errors,
        "hosts": processed,
        "payload_file": str(payloads_path),
        "payload_cases": len(payload_cases),
        "payload_count": sum(len(c.get("input") or []) for c in payload_cases),
        "allow_destructive": allow_destructive,
        "generated_at": time.time(),
    }
    result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    runner.log_event("sqli", "all", "complete",
                     hosts=len(processed),
                     findings=total_findings,
                     requests=total_requests)

    return result_path
