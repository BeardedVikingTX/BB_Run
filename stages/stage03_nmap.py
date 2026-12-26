"""
BB_Run — stages/stage03_nmap.py
Valhalla Security Labs

Stage 3: Nmap port & service discovery.

Input :  live_scope.json          (from stage 2 — array of LiveHost)
Output:  nmap/<ip>.json           (one per unique IP — cache key)
         nmap_result.json         (provenance / audit trail)

Tools:   nmap (-oX XML output) + nmap2json (XML -> JSON)

Scan tiers (config-gated):
  Tier 1 (default): top-1000 ports, -sV -sC, WAF-detect NSE scripts.
                    Fast, WAF-safe, runs automatically.
  Tier 2 (opt-in):  all 65535 ports, slower timing, evasion flags.
                    Only for hosts you explicitly flag.

Contract with stage 4+:
  nmap/<ip>.json is one NmapResult. Stage 4 reads live_scope.json for
  URLs and nmap/<ip>.json for ports — they're keyed differently (URL vs IP)
  so stage 4 joins on hostname -> IP.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Optional

from lib.normalize import url_host, dedupe_preserve_order
from lib.runner import Runner
from lib.schema import NmapResult, NmapPort, ARTIFACTS, nmap_path


# -----------------------------------------------------------------------------
# XML -> NmapResult via nmap2json
# -----------------------------------------------------------------------------

def _xml_to_nmap_result(
    xml_path: Path,
    host: str,
    ip: str,
) -> Optional[NmapResult]:
    """
    Convert nmap XML to our NmapResult schema using nmap2json.

    nmap2json returns a list of host objects (one per host in the XML).
    We expect exactly one because we scan one IP at a time.

    Falls back to a minimal hand-parse if nmap2json isn't installed —
    better to get partial results than crash the stage.
    """
    try:
        from nmap2json import nmap_file_to_json
    except ImportError:
        return _xml_to_nmap_result_fallback(xml_path, host, ip)

    try:
        hosts = nmap_file_to_json(str(xml_path), wipe_notopen=True)
    except Exception:
        return _xml_to_nmap_result_fallback(xml_path, host, ip)

    if not hosts:
        # Host is down or nothing found
        return NmapResult(host=host, ip=ip, ports=[])

    h = hosts[0] if isinstance(hosts, list) else hosts

    ports: list[NmapPort] = []
    raw_ports = h.get("ports") or []
    for p in raw_ports:
        if not isinstance(p, dict):
            continue
        # nmap2json port shape: {port, protocol, state, service, ...}
        # scripts may be nested under "scripts" or "script"
        scripts = p.get("scripts") or p.get("script") or {}
        if isinstance(scripts, list):
            # list of {id, output} or {name, output}
            scripts_dict = {}
            for s in scripts:
                if isinstance(s, dict):
                    sid = s.get("id") or s.get("name") or "unknown"
                    scripts_dict[str(sid)] = str(s.get("output", ""))
            scripts = scripts_dict
        elif not isinstance(scripts, dict):
            scripts = {}

        try:
            port_num = int(p.get("port") or p.get("portid") or 0)
        except (TypeError, ValueError):
            continue

        ports.append(NmapPort(
            port=port_num,
            protocol=str(p.get("protocol", "tcp")),
            state=str(p.get("state", "unknown")),
            service=p.get("service"),
            product=p.get("product"),
            version=p.get("version"),
            extra_info=p.get("extrainfo") or p.get("extra_info"),
            scripts=scripts,
        ))

    # OS matches
    os_matches: list[str] = []
    raw_os = h.get("os") or h.get("osmatch") or []
    if isinstance(raw_os, list):
        for o in raw_os:
            if isinstance(o, dict):
                name = o.get("name") or o.get("os") or ""
                if name:
                    os_matches.append(str(name))
            elif isinstance(o, str):
                os_matches.append(o)
    elif isinstance(raw_os, str) and raw_os:
        os_matches.append(raw_os)

    return NmapResult(
        host=host,
        ip=ip,
        hostname=h.get("hostname") or h.get("hostnames"),
        os_matches=os_matches,
        ports=ports,
        raw_xml_path=str(xml_path),
    )


def _xml_to_nmap_result_fallback(
    xml_path: Path,
    host: str,
    ip: str,
) -> Optional[NmapResult]:
    """
    Minimal stdlib XML parse if nmap2json is unavailable.
    Only extracts port/service/state — no scripts, no OS.
    Enough to keep the pipeline moving.
    """
    import xml.etree.ElementTree as ET

    try:
        tree = ET.parse(str(xml_path))
    except Exception:
        return None

    root = tree.getroot()
    ports: list[NmapPort] = []

    for port_el in root.iter("port"):
        try:
            port_num = int(port_el.get("portid", "0"))
        except ValueError:
            continue
        state_el = port_el.find("state")
        state = state_el.get("state", "unknown") if state_el is not None else "unknown"
        svc_el = port_el.find("service")
        service = product = version = None
        if svc_el is not None:
            service = svc_el.get("name")
            product = svc_el.get("product")
            version = svc_el.get("version")

        ports.append(NmapPort(
            port=port_num,
            protocol=port_el.get("protocol", "tcp"),
            state=state,
            service=service,
            product=product,
            version=version,
        ))

    return NmapResult(
        host=host,
        ip=ip,
        ports=ports,
        raw_xml_path=str(xml_path),
    )


# -----------------------------------------------------------------------------
# Scan command builders
# -----------------------------------------------------------------------------

def _build_tier1_cmd(ip: str, xml_out: Path, cfg: dict) -> list[str]:
    """
    Tier 1: fast, WAF-safe. Top-1000 ports, service detect, default scripts,
    WAF fingerprint scripts. No OS detection.
    """
    nmap_cfg = cfg.get("nmap", {})
    rate_cfg = cfg.get("rate", {})
    timing = rate_cfg.get("nmap_timing", "T4")
    max_retries = rate_cfg.get("nmap_max_retries", 2)

    cmd = [
        cfg["tools"]["nmap"],
        "-Pn",                    # skip ping — cloud/WAF hosts drop ICMP 
        "-sS",                    # SYN scan (requires root; falls back to -sT if not)
        "-sV",                    # service/version detection
        "-sC",                    # default NSE scripts
        "--top-ports", "1000",    # not -p- — keep it fast and safe 
        "--open",                 # only report open ports 
        "-T", timing,             # T4 default; override to T2 for paranoid
        "--max-retries", str(max_retries),
        "-oX", str(xml_out),
        # WAF detection scripts — cheap, informative, safe
        "--script", "http-waf-detect,http-waf-fingerprint,http-methods,ssl-cert",
        ip,
    ]
    return cmd


def _build_tier2_cmd(ip: str, xml_out: Path, cfg: dict) -> list[str]:
    """
    Tier 2: full 65,535 TCP ports, slower timing, evasion options.
    Only run on hosts you explicitly flag as worth the time/noise.
    """
    nmap_cfg = cfg.get("nmap", {})
    tier2 = nmap_cfg.get("tier2", {})

    timing = tier2.get("timing", "T2")        # T2 = polite, IDS-evasive 
    scan_delay = tier2.get("scan_delay", "200ms")

    cmd = [
        cfg["tools"]["nmap"],
        "-Pn",
        "-sS",
        "-sV",
        "-sC",
        "-p-",                    # ALL 65,535 TCP ports 
        "--open",
        "-T", timing,
        "--scan-delay", scan_delay,
        "--max-retries", "1",
        "-oX", str(xml_out),
        "--script", "http-waf-detect,http-waf-fingerprint,http-methods,ssl-cert",
    ]

    # Evasion flags — opt-in only, never default
    if tier2.get("fragment", False):
        cmd.append("-f")          # fragment packets [citation:4]
    if tier2.get("decoy", False):
        cmd.extend(["-D", "RND:5"])  # 5 random decoys [citation:3][citation:4]
    if tier2.get("source_port", False):
        cmd.extend(["--source-port", "53"])  # source port 53 [citation:3]
    if tier2.get("data_length", 0):
        cmd.extend(["--data-length", str(tier2["data_length"])])

    cmd.append(ip)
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
    full_scan_hosts: Optional[list[str]] = None,
) -> Path:
    """
    Run stage 3. Returns path to nmap_result.json (provenance).

    full_scan_hosts: optional list of hostnames/IPs to run Tier 2 on.
                     If None, reads nmap.tier2.hosts from config.
    """
    result_path = run_dir / "nmap_result.json"
    nmap_dir = run_dir / ARTIFACTS["nmap_dir"]
    nmap_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Read live_scope -------------------------------------------------
    if not live_scope_path.exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} — "
            f"run stage 2 (httpx) first"
        )

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    if not live_hosts:
        result_path.write_text(json.dumps({"scanned_ips": 0, "reason": "empty live_scope"}))
        runner.log_event("nmap", "all", "complete", scanned=0, reason="empty live_scope")
        return result_path

    # --- 2. Build IP -> hosts mapping ---------------------------------------
    # Multiple subdomains can share an IP. We scan the IP once, but record
    # every hostname that points at it (so stage 4 can join back).
    ip_to_hosts: dict[str, list[str]] = {}
    host_to_ip: dict[str, str] = {}

    for lh in live_hosts:
        hostname = lh.get("host") or url_host(lh.get("url", ""))
        ip = lh.get("host_ip") or lh.get("ip")
        if not hostname or not ip:
            continue
        ip = str(ip).strip()
        hostname = str(hostname).strip().lower()
        if ip not in ip_to_hosts:
            ip_to_hosts[ip] = []
        if hostname not in ip_to_hosts[ip]:
            ip_to_hosts[ip].append(hostname)
        host_to_ip[hostname] = ip

    unique_ips = sorted(ip_to_hosts.keys())
    if not unique_ips:
        result_path.write_text(json.dumps({"scanned_ips": 0, "reason": "no IPs in live_scope"}))
        runner.log_event("nmap", "all", "complete", scanned=0, reason="no IPs")
        return result_path

    # --- 3. Determine Tier 2 targets ----------------------------------------
    tier2_cfg = cfg.get("nmap", {}).get("tier2", {})
    tier2_enabled = tier2_cfg.get("enabled", False)

    if full_scan_hosts is None:
        full_scan_hosts = tier2_cfg.get("hosts", []) or []
    full_scan_set = {str(h).strip().lower() for h in (full_scan_hosts or [])}

    # Map tier2 hostnames to IPs
    tier2_ips: set[str] = set()
    for h in full_scan_set:
        if h in host_to_ip:
            tier2_ips.add(host_to_ip[h])
        elif h in ip_to_hosts:
            tier2_ips.add(h)  # already an IP

    # --- 4. Scan each unique IP ---------------------------------------------
    scanned: list[dict] = []
    cache_hits: list[str] = []
    errors: list[dict] = []
    timeout_per_host = cfg.get("timeouts", {}).get("nmap", 1800)

    for ip in unique_ips:
        out_json = nmap_path(run_dir, ip)
        xml_path = nmap_dir / f"{ip}.xml"

        # Idempotent skip (per IP)
        if out_json.exists() and not force:
            cache_hits.append(ip)
            runner.log_event("nmap", ip, "skip", reason="cached")
            continue

        # Safety rail: guard_host works on hostnames/IPs both
        safe, reason = runner.guard_host(ip)
        if not safe:
            errors.append({"ip": ip, "error": f"denied:{reason}"})
            runner.log_event("nmap", ip, "denied", reason=reason)
            continue

        use_tier2 = tier2_enabled and (ip in tier2_ips)
        if use_tier2:
            cmd = _build_tier2_cmd(ip, xml_path, cfg)
            tier_label = "tier2"
        else:
            cmd = _build_tier1_cmd(ip, xml_path, cfg)
            tier_label = "tier1"

        # Run nmap
        res = runner.run("nmap", ip, cmd, timeout=timeout_per_host)

        if not res.ok and not xml_path.exists():
            errors.append({"ip": ip, "error": res.error or f"exit {res.returncode}"})
            continue

        # Convert XML -> NmapResult
        # Pick the first hostname for this IP as the "host" field
        primary_host = ip_to_hosts[ip][0] if ip_to_hosts.get(ip) else ip
        nmap_res = _xml_to_nmap_result(xml_path, primary_host, ip)
        if nmap_res is None:
            errors.append({"ip": ip, "error": "xml parse failed"})
            continue

        # Record all hostnames that map to this IP (stage 4 joins on this)
        nmap_res_dict = nmap_res.model_dump()
        nmap_res_dict["hosts_on_ip"] = ip_to_hosts.get(ip, [])
        nmap_res_dict["scan_tier"] = tier_label

        out_json.write_text(json.dumps(nmap_res_dict, indent=2), encoding="utf-8")

        open_count = len(nmap_res.open_ports)
        scanned.append({
            "ip": ip,
            "hosts": ip_to_hosts.get(ip, []),
            "tier": tier_label,
            "open_ports": open_count,
            "total_ports_scanned": len(nmap_res.ports),
        })
        runner.log_event("nmap", ip, "complete", tier=tier_label,
                         open_ports=open_count, hosts=len(ip_to_hosts.get(ip, [])))

    # --- 5. Write provenance ------------------------------------------------
    result = {
        "unique_ips": len(unique_ips),
        "scanned": len(scanned),
        "cache_hits": len(cache_hits),
        "errors": errors,
        "tier2_enabled": tier2_enabled,
        "tier2_ips": sorted(tier2_ips),
        "scans": scanned,
        "generated_at": time.time(),
    }
    result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    runner.log_event("nmap", "all", "complete",
                     ips=len(unique_ips), scanned=len(scanned),
                     cached=len(cache_hits), errors=len(errors))

    return result_path
