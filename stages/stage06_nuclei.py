"""
BB_Run — stages/stage06_nuclei.py
Valhalla Security Labs

Stage 6: Nuclei template-based vulnerability scanning.

Input :  ffuf/<host>.json         (from stage 4 — URL inventory)
         live_scope.json          (from stage 2 — fallback if ffuf missing)
Output:  nuclei/<host>.jsonl      (one JSONL file per host — findings)
         nuclei_result.json       (provenance / audit trail)

Tools:   nuclei (-jsonl)

Contract with stage 7:
  nuclei/<host>.jsonl -> one JSON object per line, each a NucleiFinding.
  Stage 7 (zap) reads live_scope.json for targets; nuclei findings are
  for your triage, not for ZAP's input.

Nuclei realities:
  - Default rate limit is 150 req/s — we override from config [citation:3]
  - DoS/fuzz templates are excluded by default; -itags required to run them [citation:8]
  - JSONL output (-jsonl) is the machine-readable contract [citation:1]
  - Custom headers (-H) carry the research header for traffic tagging [citation:2]
  - -severity filters which templates run; -exclude-tags drops noisy ones [citation:1]
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

from lib.normalize import normalize_url, url_host
from lib.runner import Runner
from lib.schema import NucleiFinding, ARTIFACTS, nuclei_path


# -----------------------------------------------------------------------------
# JSONL parsing
# -----------------------------------------------------------------------------

def _parse_nuclei_jsonl(jsonl_path: Path) -> list[NucleiFinding]:
    """
    Parse nuclei -jsonl output into NucleiFinding objects.

    Nuclei JSONL shape (per finding):
      {
        "template-id": "tech-detect",
        "template-path": "...",
        "info": {
          "name": "Wappalyzer Technology Detection",
          "severity": "info",
          "tags": ["tech"],
          ...
        },
        "type": "http",
        "host": "https://example.com",
        "matched-at": "https://example.com",
        "extracted-results": [...],
        "matcher-name": "...",
        "timestamp": "2024-..."
      }

    We flatten info.* into top-level fields AND keep the raw object
    under `raw` so nothing is lost when nuclei adds fields.
    """
    if not jsonl_path.exists():
        return []

    findings: list[NucleiFinding] = []

    for line in jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue

        if not isinstance(rec, dict):
            continue

        info = rec.get("info") if isinstance(rec.get("info"), dict) else {}

        # tags can be list or comma-string in some nuclei versions
        tags_raw = info.get("tags")
        if isinstance(tags_raw, list):
            tags = [str(t) for t in tags_raw if t]
        elif isinstance(tags_raw, str):
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
        else:
            tags = []

        extracted = rec.get("extracted-results")
        if not isinstance(extracted, list):
            extracted = []

        findings.append(NucleiFinding(
            template_id=rec.get("template-id"),
            template_path=rec.get("template-path"),
            info_name=info.get("name"),
            severity=info.get("severity"),
            host=rec.get("host"),
            matched_at=rec.get("matched-at"),
            type=rec.get("type"),
            matcher_name=rec.get("matcher-name"),
            extracted_results=[str(x) for x in extracted],
            tags=tags,
            timestamp=rec.get("timestamp"),
            raw=rec,  # preserve everything
        ))

    return findings


# -----------------------------------------------------------------------------
# Command builder
# -----------------------------------------------------------------------------

def _nuclei_cmd(
    urls_file: Path,
    out_jsonl: Path,
    cfg: dict,
) -> list[str]:
    """
    Build one nuclei invocation for a host's URL list.

    Key flags:
      -l <file>              target list (one URL per line)
      -jsonl                 JSONL output (machine-readable contract)
      -o <file>              output file
      -severity <list>       which severities to run
      -exclude-tags <list>   drop noisy/dangerous template tags
      -c <n>                 concurrent templates (from config)
      -bs <n>                bulk size (targets in parallel)
      -rl <n>                global rate limit (req/s)
      -H <header>            custom header (research header, UA, auth)
      -stats                 live progress counter
      -silent                findings only in stdout
      -nc                    no color (clean logs)
      -timeout <sec>         per-request timeout
      -retries <n>           retry failed requests
    """
    nuc_cfg = cfg.get("nuclei", {})
    rate_cfg = cfg.get("rate", {})

    cmd = [
        cfg["tools"]["nuclei"],
        "-l", str(urls_file),
        "-jsonl",
        "-o", str(out_jsonl),
        "-nc",  # no color
    ]

    # Severity filter
    severity = nuc_cfg.get("severity", "low,medium,high,critical")
    if severity:
        cmd.extend(["-severity", str(severity)])

    # Exclude tags (dos, fuzz by default — dangerous/noisy)
    exclude_tags = nuc_cfg.get("exclude_tags", []) or []
    if exclude_tags:
        cmd.extend(["-exclude-tags", ",".join(str(t) for t in exclude_tags)])

    # Concurrency & rate limits (from config, never nuclei defaults)
    concurrency = rate_cfg.get("nuclei_concurrency", 25)
    if concurrency:
        cmd.extend(["-c", str(concurrency)])

    bulk_size = rate_cfg.get("nuclei_bulk_size", 25)
    if bulk_size:
        cmd.extend(["-bs", str(bulk_size)])

    rate_limit = rate_cfg.get("nuclei_rate_limit", 100)
    if rate_limit:
        cmd.extend(["-rl", str(rate_limit)])

    # Per-request timeout
    req_timeout = nuc_cfg.get("request_timeout", 10)
    if req_timeout:
        cmd.extend(["-timeout", str(req_timeout)])

    # Retries
    retries = nuc_cfg.get("retries", 1)
    if retries is not None:
        cmd.extend(["-retries", str(retries)])

    # Extra flags from config (e.g. -stats, -silent)
    flags = nuc_cfg.get("flags", []) or []
    cmd.extend(flags)

    # Custom headers (research header, auth, UA) — same config block as
    # stage 4/5. -H "Key: Value" format [citation:2]
    headers = cfg.get("http", {}).get("headers", {}) or {}
    for k, v in headers.items():
        cmd.extend(["-H", f"{k}: {v}"])

    # Template selection — if config specifies templates/tags, use them
    templates = nuc_cfg.get("templates") or []
    if templates:
        cmd.extend(["-t", ",".join(str(t) for t in templates)])

    tags = nuc_cfg.get("tags") or []
    if tags:
        cmd.extend(["-tags", ",".join(str(t) for t in tags)])

    # Follow redirects
    if nuc_cfg.get("follow_redirects", False):
        cmd.append("-fr")

    # Omit raw request/response pairs (saves disk; findings still have
    # matched-at and extracted-results)
    if nuc_cfg.get("omit_raw", True):
        cmd.append("-or")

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
    Run stage 6. Returns path to nuclei_result.json (provenance).

    Reads ffuf/<host>.json for each host's all_urls. Falls back to
    live_scope.json's url if ffuf artifact is missing (degraded mode —
    scans root URL only, still useful).

    Raises FileNotFoundError if live_scope.json is missing.
    Never raises on per-host tool failure — logs and continues.
    """
    result_path = run_dir / "nuclei_result.json"
    nuclei_dir = run_dir / ARTIFACTS["nuclei_dir"]
    nuclei_dir.mkdir(parents=True, exist_ok=True)
    urls_dir = run_dir / "nuclei_urls"
    urls_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Read live_scope -------------------------------------------------
    if not live_scope_path.exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} — "
            f"run stage 2 (httpx) first"
        )

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    if not live_hosts:
        result_path.write_text(json.dumps({"hosts": 0, "reason": "empty live_scope"}))
        runner.log_event("nuclei", "all", "complete", hosts=0, reason="empty live_scope")
        return result_path

    # --- 2. Config ----------------------------------------------------------
    timeout_per_host = cfg.get("timeouts", {}).get("nuclei", 1800)
    ffuf_dir = run_dir / ARTIFACTS["ffuf_dir"]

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

        out_path = nuclei_path(run_dir, host)

        # Idempotent skip per host
        if out_path.exists() and not force:
            runner.log_event("nuclei", host, "skip", reason="cached")
            continue

        # Safety rail
        safe, reason = runner.guard_host(host)
        if not safe:
            errors.append({"host": host, "error": f"denied:{reason}"})
            runner.log_event("nuclei", host, "denied", reason=reason)
            continue

        # --- 3a. Build URL list for this host ------------------------------
        # Primary source: ffuf/<host>.json -> all_urls
        # Fallback: live_scope url (root only, degraded)
        urls: list[str] = []
        ffuf_artifact = ffuf_dir / f"{host}.json"

        if ffuf_artifact.exists():
            try:
                ffuf_data = json.loads(ffuf_artifact.read_text(encoding="utf-8"))
                urls = ffuf_data.get("all_urls") or []
            except (json.JSONDecodeError, OSError):
                urls = []

        if not urls:
            # Degraded mode: scan root URL only
            urls = [base_url]
            runner.log_event("nuclei", host, "degraded",
                             reason="no ffuf all_urls, using root only")

        # Write per-host URL list (nuclei -l reads one URL per line)
        urls_file = urls_dir / f"{host}.txt"
        urls_file.write_text("\n".join(urls) + "\n", encoding="utf-8")

        # --- 3b. Build and run nuclei --------------------------------------
        raw_jsonl = nuclei_dir / f"{host}_raw.jsonl"
        cmd = _nuclei_cmd(urls_file, raw_jsonl, cfg)
        res = runner.run("nuclei", host, cmd, timeout=timeout_per_host)

        # --- 3c. Parse findings --------------------------------------------
        findings = _parse_nuclei_jsonl(raw_jsonl)

        # --- 3d. Write per-host artifact -----------------------------------
        # nuclei already wrote JSONL to raw_jsonl. We copy it to the
        # canonical path so stages 7 / report generation read one file.
        out_path.write_text(
            raw_jsonl.read_text(encoding="utf-8", errors="replace")
            if raw_jsonl.exists() else "",
            encoding="utf-8",
        )

        # Count severities for provenance
        sev_counts: dict[str, int] = {}
        for f in findings:
            s = f.severity or "unknown"
            sev_counts[s] = sev_counts.get(s, 0) + 1

        processed.append({
            "host": host,
            "urls_scanned": len(urls),
            "findings": len(findings),
            "severities": sev_counts,
            "nuclei_ok": res.ok,
            "duration": res.duration,
        })
        runner.log_event(
            "nuclei", host, "complete",
            urls=len(urls),
            findings=len(findings),
            severities=sev_counts,
            nuclei_ok=res.ok,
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

    runner.log_event("nuclei", "all", "complete",
                     hosts=len(processed), errors=len(errors))

    return result_path
