"""
BB_Run — stages/stage04_ffuf.py
Valhalla Security Labs

Stage 4: URL inventory — directory/file fuzzing (ffuf) + crawling (katana).

Input :  live_scope.json          (from stage 2 — array of LiveHost)
Output:  ffuf/<host>.json         (one FfufResult per host)
         ffuf_result.json         (provenance / audit trail)

Tools:   ffuf (-of json) + katana (-jsonl)

Contract with stages 5-7:
  ffuf/<host>.json -> FfufResult. Stages 5-7 read `.all_urls` for the
  target list, and `.parameters` for query-param seeds.
  all_urls = deduped merge of ffuf hits + katana crawled URLs.

Rate limits & headers:
  - Rate/threads come from config.rate.ffuf_*
  - Extra HTTP headers (e.g. X-HackerOne-Research) come from
    config.http.headers and are appended to every ffuf/katana call.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, parse_qs

from lib.normalize import (
    normalize_url,
    url_host,
    dedupe_preserve_order,
    dedupe_urls,
)
from lib.runner import Runner
from lib.schema import FfufResult, FfufHit, KatanaUrl, ARTIFACTS, ffuf_path


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------

def _header_args(cfg: dict) -> list[str]:
    """
    Build `-H 'Key: Value'` args from config.http.headers.
    Returns [] if no headers configured.
    """
    headers = cfg.get("http", {}).get("headers", {}) or {}
    args: list[str] = []
    for k, v in headers.items():
        args.extend(["-H", f"{k}: {v}"])
    return args


def _ffuf_cmd(
    base_url: str,
    wordlist: Path,
    out_json: Path,
    cfg: dict,
    match_codes: str,
) -> list[str]:
    """Build one ffuf invocation for a host + wordlist."""
    ffuf_cfg = cfg.get("ffuf", {})
    rate_cfg = cfg.get("rate", {})

    cmd = [
        cfg["tools"]["ffuf"],
        "-u", f"{base_url.rstrip('/')}/FUZZ",
        "-w", str(wordlist),
        "-of", "json",
        "-o", str(out_json),
        "-mc", match_codes,
        "-t", str(rate_cfg.get("ffuf_threads", 40)),
        "-rate", str(rate_cfg.get("ffuf_rate_limit", 100)),
        "-ic",  # ignore wordlist comments (SecLists headers)
    ]

    # Auto-calibrate — filters soft-404 noise
    if ffuf_cfg.get("auto_calibrate", True):
        cmd.append("-ac")

    # Recursion
    if ffuf_cfg.get("recursion", True):
        cmd.extend([
            "-recursion",
            "-recursion-depth", str(ffuf_cfg.get("recursion_depth", 2)),
        ])

    # Optional size filter (0 = disabled)
    fs = ffuf_cfg.get("filter_size", 0)
    if fs:
        cmd.extend(["-fs", str(fs)])

    # Filter codes (e.g. hide 404)
    fc = ffuf_cfg.get("filter_codes", "")
    if fc:
        cmd.extend(["-fc", str(fc)])

    # Extra headers (research header, auth, etc.)
    cmd.extend(_header_args(cfg))

    return cmd


def _katana_cmd(url: str, out_jsonl: Path, cfg: dict) -> list[str]:
    """Build one katana crawl invocation."""
    kat_cfg = cfg.get("ffuf", {}).get("crawl", {})
    crawl_depth = kat_cfg.get("depth", 3)
    timeout = cfg.get("timeouts", {}).get("katana", 900)

    cmd = [
        cfg["tools"]["katana"],
        "-u", url,
        "-jsonl",
        "-o", str(out_jsonl),
        "-d", str(crawl_depth),
        "-silent",
        "-nc",
    ]

    # Crawl flags from config (e.g. -jc, -kf)
    flags = kat_cfg.get("flags", []) or []
    cmd.extend(flags)

    # Extra headers
    cmd.extend(_header_args(cfg))

    return cmd


def _parse_ffuf_json(json_path: Path, host: str) -> list[FfufHit]:
    """
    Parse ffuf's JSON output into FfufHit objects.

    ffuf output shape (v2):
      {
        "results": [
          {"input": {"FUZZ": "admin"}, "position": 1, "status": 301,
           "length": 226, "words": 9, "lines": 7,
           "content-type": "...", "redirectlocation": "...",
           "url": "https://host/admin", "host": "host", ...},
          ...
        ]
      }
    """
    if not json_path.exists():
        return []

    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []

    raw_results = data.get("results") or []
    hits: list[FfufHit] = []

    for r in raw_results:
        if not isinstance(r, dict):
            continue
        url = r.get("url")
        if not url:
            continue

        # content-type may be under "content-type" or "content_type"
        ctype = r.get("content-type") or r.get("content_type")

        # redirectlocation may be under "redirectlocation" or "redirect_location"
        redirect = r.get("redirectlocation") or r.get("redirect_location")

        try:
            status = int(r.get("status") or 0)
        except (TypeError, ValueError):
            status = 0

        hits.append(FfufHit(
            url=normalize_url(str(url)),
            status=status,
            length=r.get("length"),
            words=r.get("words"),
            lines=r.get("lines"),
            content_type=ctype,
            redirect_location=redirect,
            duration=r.get("duration"),
            resultfile=r.get("resultfile"),
        ))

    return hits


def _parse_katana_jsonl(jsonl_path: Path) -> list[KatanaUrl]:
    """
    Parse katana -jsonl output into KatanaUrl objects.

    katana JSONL shape:
      {"timestamp": "...", "request": {"method": "GET", "endpoint": "https://..."},
       "response": {"status_code": 200, ...}, ...}
    """
    if not jsonl_path.exists():
        return []

    urls: list[KatanaUrl] = []
    for line in jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue

        req = rec.get("request") or {}
        endpoint = req.get("endpoint") or req.get("url")
        if not endpoint:
            continue

        resp = rec.get("response") or {}
        status = resp.get("status_code")
        try:
            status = int(status) if status is not None else None
        except (TypeError, ValueError):
            status = None

        urls.append(KatanaUrl(
            url=normalize_url(str(endpoint)),
            method=str(req.get("method", "GET")),
            status=status,
            source=rec.get("source"),
            depth=rec.get("depth"),
        ))

    return urls


def _extract_parameters(urls: list[str]) -> list[str]:
    """
    Pull query parameter names out of a list of URLs.
    Deduped, sorted for deterministic output.
    """
    params: set[str] = set()
    for u in urls:
        try:
            q = urlparse(u).query
            if q:
                for k in parse_qs(q, keep_blank_values=True).keys():
                    if k:
                        params.add(k)
        except ValueError:
            continue
    return sorted(params)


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
    Run stage 4. Returns path to ffuf_result.json (provenance).

    Raises FileNotFoundError if live_scope.json is missing.
    Never raises on per-host tool failure — logs and continues.
    """
    result_path = run_dir / "ffuf_result.json"
    ffuf_dir = run_dir / ARTIFACTS["ffuf_dir"]
    ffuf_dir.mkdir(parents=True, exist_ok=True)
    katana_dir = run_dir / "katana_raw"
    katana_dir.mkdir(parents=True, exist_ok=True)
    ffuf_raw_dir = run_dir / "ffuf_raw"
    ffuf_raw_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Read live_scope -------------------------------------------------
    if not live_scope_path.exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} — "
            f"run stage 2 (httpx) first"
        )

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    if not live_hosts:
        result_path.write_text(json.dumps({"hosts": 0, "reason": "empty live_scope"}))
        runner.log_event("ffuf", "all", "complete", hosts=0, reason="empty live_scope")
        return result_path

    # --- 2. Config ----------------------------------------------------------
    ffuf_cfg = cfg.get("ffuf", {})
    wordlists = cfg.get("paths", {}).get("wordlists", {})
    dirs_wl = Path(wordlists.get("ffuf_dirs", ""))
    files_wl = Path(wordlists.get("ffuf_files", ""))
    match_codes = str(ffuf_cfg.get("match_codes", "200,204,301,302,307,308,401,403"))
    timeout_ffuf = cfg.get("timeouts", {}).get("ffuf", 1800)
    timeout_katana = cfg.get("timeouts", {}).get("katana", 900)
    crawl_enabled = ffuf_cfg.get("crawl", {}).get("enabled", True)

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

        out_path = ffuf_path(run_dir, host)

        # Idempotent skip per host
        if out_path.exists() and not force:
            runner.log_event("ffuf", host, "skip", reason="cached")
            continue

        # Safety rail
        safe, reason = runner.guard_host(host)
        if not safe:
            errors.append({"host": host, "error": f"denied:{reason}"})
            runner.log_event("ffuf", host, "denied", reason=reason)
            continue

        all_hits: list[FfufHit] = []
        all_crawled: list[KatanaUrl] = []
        host_errors: list[str] = []

        # --- 3a. Directory fuzzing (pass A) --------------------------------
        if dirs_wl.exists():
            dir_raw = ffuf_raw_dir / f"{host}_dirs.json"
            cmd = _ffuf_cmd(base_url, dirs_wl, dir_raw, cfg, match_codes)
            res = runner.run("ffuf", host, cmd, timeout=timeout_ffuf)
            if res.ok or dir_raw.exists():
                all_hits.extend(_parse_ffuf_json(dir_raw, host))
            else:
                host_errors.append(f"ffuf dirs: {res.error}")
        else:
            host_errors.append(f"wordlist missing: {dirs_wl}")

        # --- 3b. File fuzzing (pass B) --------------------------------------
        # Only run if dirs pass didn't already return a lot (heuristic:
        # skip files pass if dirs found >= 50 hits — the host is "big" and
        # files pass will take a while; you can force it via --force).
        if files_wl.exists() and len(all_hits) < 50:
            file_raw = ffuf_raw_dir / f"{host}_files.json"
            cmd = _ffuf_cmd(base_url, files_wl, file_raw, cfg, match_codes)
            res = runner.run("ffuf", host, cmd, timeout=timeout_ffuf)
            if res.ok or file_raw.exists():
                all_hits.extend(_parse_ffuf_json(file_raw, host))
            else:
                host_errors.append(f"ffuf files: {res.error}")

        # --- 3c. Crawl (katana) --------------------------------------------
        if crawl_enabled:
            kat_raw = katana_dir / f"{host}.jsonl"
            cmd = _katana_cmd(base_url, kat_raw, cfg)
            res = runner.run("ffuf", host, cmd, timeout=timeout_katana)
            if res.ok or kat_raw.exists():
                all_crawled.extend(_parse_katana_jsonl(kat_raw))
            else:
                host_errors.append(f"katana: {res.error}")

        # --- 3d. Merge & dedupe --------------------------------------------
        hit_urls = [h.url for h in all_hits]
        crawl_urls = [c.url for c in all_crawled]
        all_urls = dedupe_urls(hit_urls + crawl_urls)

        # Extract query parameters
        params = _extract_parameters(all_urls)

        # --- 3e. Write per-host artifact -----------------------------------
        result = FfufResult(
            host=host,
            base_url=base_url,
            hits=all_hits,
            crawled_urls=all_crawled,
            parameters=params,
            all_urls=all_urls,
        )
        out_path.write_text(
            json.dumps(result.model_dump(), indent=2),
            encoding="utf-8",
        )

        processed.append({
            "host": host,
            "ffuf_hits": len(all_hits),
            "crawled": len(all_crawled),
            "all_urls": len(all_urls),
            "parameters": len(params),
            "errors": host_errors,
        })
        runner.log_event(
            "ffuf", host, "complete",
            ffuf_hits=len(all_hits),
            crawled=len(all_crawled),
            all_urls=len(all_urls),
            params=len(params),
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

    runner.log_event("ffuf", "all", "complete",
                     hosts=len(processed), errors=len(errors))

    return result_path
