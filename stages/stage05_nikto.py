"""
BB_Run — stages/stage05_nikto.py
Valhalla Security Labs

Stage 5: Nikto web server vulnerability scanning.

Input :  live_scope.json          (from stage 2 — array of LiveHost)
         ffuf/<host>.json         (from stage 4 — URL inventory, used for context)
Output:  nikto/<host>.json        (one NiktoResult per host)
         nikto_result.json        (provenance / audit trail)

Tools:   nikto (-Format json)

Contract with stage 6+:
  nikto/<host>.json -> NiktoResult with findings[].
  Each finding has id, method, url, msg, references.

Nikto realities:
  - Loud, slow, easily fingerprinted by WAF/IDS [citation:5][citation:7]
  - JSON format changed in 2.5.0: old = flat object, new = array [citation:3]
  - -maxtime bounds scan duration; -Pause rate-limits [citation:5][citation:13]
  - -Tuning controls test categories (1-9, a-e) [citation:14]
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

from lib.normalize import normalize_url, url_host
from lib.runner import Runner
from lib.schema import NiktoResult, NiktoFinding, ARTIFACTS, nikto_path


# -----------------------------------------------------------------------------
# Nikto JSON parsing — handles old and new formats
# -----------------------------------------------------------------------------

def _parse_nikto_json(json_path: Path, host: str) -> list[NiktoFinding]:
    """
    Parse Nikto JSON output into NiktoFinding objects.

    Format 1 (old, pre-2.5.0):
      {
        "host": "...", "ip": "...", "port": "...", "banner": "...",
        "vulnerabilities": [
          {"id": "999957", "method": "GET", "url": "/", "msg": "..."},
          ...
        ]
      }

    Format 2 (new, 2.5.0+):
      [
        {
          "host": "...", "ip": "...", "port": "...", "banner": "...",
          "vulnerabilities": [
            {"id": "999986", "method": "GET", "url": "/", "msg": "...",
             "references": "..."},
            ...
          ]
        }
      ]

    Both have the same vulnerabilities array shape. The only difference is
    whether the top-level is an object or an array.
    """
    if not json_path.exists():
        return []

    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []

    # Normalize to a list of host objects
    if isinstance(data, list):
        hosts = data
    elif isinstance(data, dict):
        hosts = [data]
    else:
        return []

    findings: list[NiktoFinding] = []

    for h in hosts:
        if not isinstance(h, dict):
            continue
        vulns = h.get("vulnerabilities") or []
        if not isinstance(vulns, list):
            continue

        for v in vulns:
            if not isinstance(v, dict):
                continue

            # id can be string or int
            vid = v.get("id")
            if vid is not None:
                vid = str(vid)

            findings.append(NiktoFinding(
                id=vid,
                method=v.get("method"),
                url=v.get("url"),
                msg=v.get("msg") or v.get("finding"),
                references=v.get("references"),
            ))

    return findings


# -----------------------------------------------------------------------------
# Command builder
# -----------------------------------------------------------------------------

def _nikto_cmd(
    base_url: str,
    out_json: Path,
    cfg: dict,
) -> list[str]:
    """
    Build one Nikto invocation for a host.

    Key flags:
      -h <url>           target URL
      -o <file>          output file
      -Format json       JSON output (format inferred from extension anyway)
      -maxtime <dur>     cap scan duration (e.g. "10m", "30m")
      -Pause <sec>       delay between tests (rate-limit / reduce detection)
      -Tuning <cats>     test categories (1-9, a-e)
      -Add-header        custom headers (research header, auth, etc.)
    """
    nikto_cfg = cfg.get("nikto", {})

    cmd = [
        cfg["tools"]["nikto"],
        "-h", base_url,
        "-o", str(out_json),
        "-Format", "json",
    ]

    # Max time — critical for bounded scans
    maxtime = nikto_cfg.get("maxtime", "10m")
    if maxtime:
        cmd.extend(["-maxtime", str(maxtime)])

    # Tuning — which test categories to run
    tuning = nikto_cfg.get("tuning", "123456789")
    if tuning:
        cmd.extend(["-Tuning", str(tuning)])

    # Pause between tests (rate limiting)
    pause = nikto_cfg.get("pause")
    if pause:
        cmd.extend(["-Pause", str(pause)])

    # Timeout per request
    timeout = nikto_cfg.get("timeout")
    if timeout:
        cmd.extend(["-timeout", str(timeout)])

    # Extra HTTP headers (research header, auth, custom UA)
    headers = cfg.get("http", {}).get("headers", {}) or {}
    for k, v in headers.items():
        cmd.extend(["-Add-header", f"{k}: {v}"])

    # User-Agent override if configured
    ua = nikto_cfg.get("user_agent")
    if ua:
        cmd.extend(["-useragent", ua])

    # Evasion — opt-in only, never default (noisy/risky)
    evasion = nikto_cfg.get("evasion")
    if evasion:
        cmd.extend(["-evasion", str(evasion)])

    # Follow redirects if configured
    if nikto_cfg.get("follow_redirects", False):
        cmd.append("-followredirects")

    return cmd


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
    """
    Run stage 5. Returns path to nikto_result.json (provenance).

    Raises FileNotFoundError if live_scope.json is missing.
    Never raises on per-host tool failure — logs and continues.
    """
    result_path = run_dir / "nikto_result.json"
    nikto_dir = run_dir / ARTIFACTS["nikto_dir"]
    nikto_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Read live_scope -------------------------------------------------
    if not live_scope_path.exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} — "
            f"run stage 2 (httpx) first"
        )

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    if not live_hosts:
        result_path.write_text(json.dumps({"hosts": 0, "reason": "empty live_scope"}))
        runner.log_event("nikto", "all", "complete", hosts=0, reason="empty live_scope")
        return result_path

    # --- 2. Config ----------------------------------------------------------
    timeout_per_host = cfg.get("timeouts", {}).get("nikto", 1200)

    # --- 3. Per-host loop ---------------------------------------------------
    processed: list[dict] = []
    errors: list[dict] = []

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url:
            continue
        base_url = normalize_url(str(raw_url))
        host = lh.get("host") or url_host(base_url)
        if not host:
            continue

        out_path = nikto_path(run_dir, host)

        # Idempotent skip per host
        if out_path.exists() and not force:
            runner.log_event("nikto", host, "skip", reason="cached")
            continue

        # Safety rail
        safe, reason = runner.guard_host(host)
        if not safe:
            errors.append({"host": host, "error": f"denied:{reason}"})
            runner.log_event("nikto", host, "denied", reason=reason)
            continue

        # --- 3a. Build and run Nikto ---------------------------------------
        raw_json = nikto_dir / f"{host}_raw.json"
        cmd = _nikto_cmd(base_url, raw_json, cfg)
        res = runner.run("nikto", host, cmd, timeout=timeout_per_host)

        # --- 3b. Parse results ---------------------------------------------
        # Nikto may write the JSON file even on non-zero exit (e.g. partial
        # scan due to maxtime). Parse whatever's there.
        findings = _parse_nikto_json(raw_json, host)

        # --- 3c. Write per-host artifact -----------------------------------
        result = NiktoResult(
            host=host,
            base_url=base_url,
            findings=findings,
            scan_duration_seconds=res.duration if res.ok else None,
            raw_output_path=str(raw_json) if raw_json.exists() else None,
        )
        out_path.write_text(
            json.dumps(result.model_dump(), indent=2),
            encoding="utf-8",
        )

        processed.append({
            "host": host,
            "findings": len(findings),
            "nikto_ok": res.ok,
            "duration": res.duration,
        })
        runner.log_event(
            "nikto", host, "complete",
            findings=len(findings),
            nikto_ok=res.ok,
            duration=res.duration,
        )

    # --- 4. Write provenance ------------------------------------------------
    result = {
        "hosts_in_scope": len(live_hosts),
        "hosts_processed": len(processed),
        "errors": errors,
        "hosts": processed,
        "generated_at": time.time(),
    }
    result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    runner.log_event("nikto", "all", "complete",
                     hosts=len(processed), errors=len(errors))

    return result_path
