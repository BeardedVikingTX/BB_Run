"""
BB_Run — stages/stage02_httpx.py
Valhalla Security Labs

Stage 2: HTTPX live host discovery.

Input :  full_scope.txt           (from stage 1 — one host per line)
Output:  live_scope.json          (array of LiveHost — contract for stages 3-7)
         live_scope_result.json   (provenance / audit trail)

Tools:   httpx (-json JSONL output)

Contract with stage 3+:
  live_scope.json is a JSON ARRAY of LiveHost objects. Each LiveHost has
  url, status_code, title, tech[], host_ip, cname[], tls_*, favicon_hash.
  Stages 3-7 read this and never touch full_scope.txt again.

Safety: any host that resolves into a deny_cidr is dropped here with a
logged reason. It never reaches nmap/ffuf/nikto/nuclei/zap.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

from lib.normalize import (
    normalize_url,
    url_host,
    is_ip,
)
from lib.runner import Runner
from lib.schema import LiveHost, ARTIFACTS


# -----------------------------------------------------------------------------
# Small coercion helpers
# -----------------------------------------------------------------------------

def _first(value) -> Optional[str]:
    """httpx emits some fields as string or list-of-string. Normalize to first."""
    if value is None:
        return None
    if isinstance(value, list):
        return str(value[0]) if value else None
    return str(value)


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(x) for x in value if x not in (None, "")]
    s = str(value).strip()
    return [s] if s else []


def _cdn_from_record(rec: dict) -> tuple[Optional[str], Optional[str]]:
    """
    httpx CDN detection has shifted across versions:
      - older: only `cdn` (bool)
      - newer: `cdn_name` + `cdn_type`
    Be tolerant of both.
    """
    cdn_name = rec.get("cdn_name")
    cdn_type = rec.get("cdn_type")
    if cdn_name:
        return cdn_name, cdn_type
    if rec.get("cdn") is True:
        return "unknown", cdn_type
    return None, None


# -----------------------------------------------------------------------------
# httpx JSON -> LiveHost adapter
# -----------------------------------------------------------------------------

def _httpx_to_livehost(rec: dict) -> Optional[LiveHost]:
    """
    Map a raw httpx -json record into a LiveHost.

    httpx field reference (stable core across recent versions):
      input          original URL before redirects
      url            final URL (after -follow-redirects)
      scheme         "http" | "https"
      host           hostname (or IP in older httpx)
      port           port as string
      status_code    int
      title          page title
      tech           list of technologies
      webserver      server banner
      content_type   Content-Type header
      content_length int
      location       Location header (on 3xx)
      cname          list of CNAMEs
      host_ip        IP address (newer httpx)
      tls            {subject_cn, issuer_cn, not_after, ...} or null
      favicon        hash string, int, or {"hash": ...}
      cdn_name       CDN name (newer)
      cdn_type       CDN type (newer)
      cdn            bool (older)

    Returns None if the record is unusable (no url / malformed).
    """
    if not isinstance(rec, dict):
        return None

    raw_url = rec.get("url") or rec.get("input")
    if not raw_url:
        return None

    url = normalize_url(str(raw_url))

    # --- host_ip: prefer `host_ip`; fall back to `host` if it's an IP
    host_ip = rec.get("host_ip")
    if not host_ip:
        maybe_host = rec.get("host")
        if maybe_host and is_ip(str(maybe_host)):
            host_ip = str(maybe_host)
    if host_ip:
        host_ip = _first(host_ip)

    # --- TLS
    tls = rec.get("tls") if isinstance(rec.get("tls"), dict) else {}
    tls_subject = tls.get("subject_cn") or tls.get("subject_dn")
    tls_issuer = tls.get("issuer_cn") or tls.get("issuer_dn")
    tls_expiry = tls.get("not_after") or tls.get("expire") or tls.get("expiration")

    # --- favicon (string | int | {"hash": ...})
    fav = rec.get("favicon")
    favicon_hash: Optional[str] = None
    if isinstance(fav, dict):
        favicon_hash = str(fav.get("hash")) if fav.get("hash") is not None else None
    elif fav is not None:
        favicon_hash = str(fav)

    # --- status code
    status = rec.get("status_code")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None

    # --- CDN (single call into locals)
    cdn_name, cdn_type = _cdn_from_record(rec)

    try:
        lh = LiveHost(
            url=url,
            status_code=status,
            title=rec.get("title"),
            final_url=normalize_url(str(rec["url"])) if rec.get("url") else None,
            input=rec.get("input"),
            host=rec.get("host"),
            port=str(rec.get("port")) if rec.get("port") is not None else None,
            scheme=rec.get("scheme"),
            webserver=rec.get("webserver"),
            content_length=rec.get("content_length"),
            content_type=rec.get("content_type"),
            location=rec.get("location"),
            tech=_as_list(rec.get("tech")),
            cdn_name=cdn_name,
            cdn_type=cdn_type,
            cname=_as_list(rec.get("cname")),
            host_ip=host_ip,
            tls_subject_cn=tls_subject,
            tls_issuer=tls_issuer,
            tls_expiry=str(tls_expiry) if tls_expiry else None,
            favicon_hash=favicon_hash,
        )
        return lh
    except Exception:
        # Schema validation failed for this record — skip, don't crash stage
        return None


# -----------------------------------------------------------------------------
# Stage entry point
# -----------------------------------------------------------------------------

def run_stage(
    runner: Runner,
    full_scope_path: Path,
    run_dir: Path,
    cfg: dict,
    force: bool = False,
) -> Path:
    """
    Run stage 2. Returns path to live_scope.json.

    Raises FileNotFoundError if full_scope.txt is missing.
    Never raises on httpx failure — returns an empty live_scope.json with
    provenance showing why.
    """
    live_scope_path = run_dir / ARTIFACTS["live_scope"]
    result_path = run_dir / "live_scope_result.json"
    raw_jsonl_path = run_dir / "httpx_raw.jsonl"

    # Idempotent skip
    if live_scope_path.exists() and not force:
        runner.log_event("httpx", "all", "skip", reason="output exists",
                         path=str(live_scope_path))
        return live_scope_path

    # --- 1. Read scope ------------------------------------------------------
    if not full_scope_path.exists():
        raise FileNotFoundError(
            f"full_scope.txt not found at {full_scope_path} — "
            f"run stage 1 (scope) first, or check that --services included scope"
        )

    scope_hosts = [
        l.strip() for l in full_scope_path.read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    if not scope_hosts:
        live_scope_path.write_text("[]")
        runner.log_event("httpx", "all", "complete", live=0, reason="empty scope")
        return live_scope_path

    # --- 2. Build httpx command --------------------------------------------
    httpx_cfg = cfg.get("httpx", {})
    rate_cfg = cfg.get("rate", {})
    timeout = cfg.get("timeouts", {}).get("httpx", 1800)

    cmd = [
        cfg["tools"]["httpx"],
        "-l", str(full_scope_path),
        "-json",
        "-o", str(raw_jsonl_path),
        *httpx_cfg.get("flags", []),
        "-threads", str(rate_cfg.get("httpx_threads", 50)),
        "-rate-limit", str(rate_cfg.get("httpx_rate_limit", 100)),
    ]

    # --- 3. Run httpx -------------------------------------------------------
    res = runner.run("httpx", "all", cmd, timeout=timeout)

    if not res.ok:
        live_scope_path.write_text("[]")
        runner.log_event("httpx", "all", "complete",
                         live=0, error=res.error, reason="httpx failed")
        return live_scope_path

    # --- 4. Read JSONL ------------------------------------------------------
    if not raw_jsonl_path.exists():
        live_scope_path.write_text("[]")
        runner.log_event("httpx", "all", "complete",
                         live=0, reason="no output file (no live hosts)")
        return live_scope_path

    raw_lines = raw_jsonl_path.read_text(
        encoding="utf-8", errors="replace"
    ).splitlines()
    raw_count = len([l for l in raw_lines if l.strip()])

    # --- 5. Convert, filter, safety-check ----------------------------------
    live_codes = set(httpx_cfg.get("live_status_codes", []))
    live_hosts: list[LiveHost] = []
    denied_hosts: list[dict] = []
    skipped_non_live = 0
    skipped_parse_error = 0

    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            skipped_parse_error += 1
            continue

        lh = _httpx_to_livehost(rec)
        if lh is None:
            skipped_parse_error += 1
            continue

        if lh.status_code not in live_codes:
            skipped_non_live += 1
            continue

        hostname = lh.host or url_host(lh.url)
        safe, reason = runner.guard_host(hostname)
        if not safe:
            denied_hosts.append(
                {"host": hostname, "url": lh.url, "reason": reason}
            )
            runner.log_event("httpx", hostname, "denied", reason=reason)
            continue

        live_hosts.append(lh)

    # --- 6. Dedupe by canonical URL ----------------------------------------
    seen_urls: set[str] = set()
    deduped: list[LiveHost] = []
    for lh in live_hosts:
        if lh.url in seen_urls:
            continue
        seen_urls.add(lh.url)
        deduped.append(lh)

    # --- 7. Write live_scope.json ------------------------------------------
    live_scope_path.write_text(
        json.dumps([lh.model_dump() for lh in deduped], indent=2),
        encoding="utf-8",
    )

    # --- 8. Write provenance ------------------------------------------------
    result = {
        "input_hosts": len(scope_hosts),
        "raw_httpx_records": raw_count,
        "live_hosts": len(deduped),
        "skipped_non_live_status": skipped_non_live,
        "skipped_parse_error": skipped_parse_error,
        "denied_hosts": denied_hosts,
        "httpx_ok": res.ok,
        "httpx_duration": res.duration,
        "generated_at": time.time(),
        "live_status_codes": sorted(live_codes),
    }
    result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    runner.log_event(
        "httpx", "all", "complete",
        input=len(scope_hosts),
        live=len(deduped),
        denied=len(denied_hosts),
        non_live=skipped_non_live,
        output=str(live_scope_path),
    )

    return live_scope_path
