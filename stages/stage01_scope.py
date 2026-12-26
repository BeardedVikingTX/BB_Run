"""
BB_Run — stages/01_scope.py
Valhalla Security Labs

Stage 1: Scope expansion.

Input :  domains.txt (wildcards, literal hosts, comments, blanks)
Output:  full_scope.txt      — newline-delimited hosts, deduped, sorted
         scope_result.json   — full provenance / audit trail

Tools:   subfinder (primary), amass (optional second source),
         DNS bruteforce fallback via SecLists when results are thin.

Contract with stage 2 (httpx):
  full_scope.txt contains ONLY valid, normalized hostnames — no wildcards
  (they've been expanded), no IPs, no duplicates, no comments. Stage 2
  reads it line-by-line and feeds httpx directly.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

from lib.normalize import (
    normalize_domain,
    is_wildcard,
    wildcard_base,
    is_valid_domain,
    split_scope_entries,
    dedupe_preserve_order,
)
from lib.runner import Runner
from lib.schema import ScopeEntry, ScopeResult, ARTIFACTS


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------

def _read_domains_file(path: Path) -> list[str]:
    """Read raw lines from domains.txt. Comments/blanks dropped by caller."""
    if not path.exists():
        raise FileNotFoundError(f"domains file not found: {path}")
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def _is_in_scope(host: str, allowed_bases: list[str]) -> bool:
    """
    True if host equals or is a subdomain of any allowed base.
    Used to flag 'suspect' discoveries that subfinder returned from a
    third-party source but that don't actually belong to our scope.
    """
    h = normalize_domain(host)
    for base in allowed_bases:
        b = wildcard_base(base)  # '*.example.com' or 'example.com' -> 'example.com'
        if h == b or h.endswith("." + b):
            return True
    return False


def _run_subfinder(
    runner: Runner,
    base: str,
    cfg: dict,
) -> tuple[list[str], dict]:
    """
    Run subfinder for one wildcard base. Returns (hosts, meta).
    Never raises — returns empty list with meta explaining failure.
    """
    tool = cfg["tools"]["subfinder"]
    flags = cfg.get("subfinder", {}).get("flags", ["-all", "-recursive", "-silent"])
    timeout = cfg.get("subfinder", {}).get("timeout_per_wildcard", 900)

    cmd = [tool, "-d", base, *flags]
    res = runner.run("scope", f"*.{base}", cmd, timeout=timeout)

    meta = {
        "tool": "subfinder",
        "cmd": cmd,
        "ok": res.ok,
        "duration": res.duration,
        "error": res.error,
        "raw_lines": 0,
    }
    if not res.ok:
        return [], meta

    lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
    meta["raw_lines"] = len(lines)

    # subfinder emits one host per line. Normalize each; drop anything
    # that isn't a valid domain (subfinder rarely emits garbage, but
    # sources vary, and a stray "connection reset" line from a broken
    # source can end up in stdout).
    hosts = []
    for line in lines:
        h = normalize_domain(line)
        if h and is_valid_domain(h):
            hosts.append(h)
    return dedupe_preserve_order(hosts), meta


def _run_amass(
    runner: Runner,
    base: str,
    cfg: dict,
) -> tuple[list[str], dict]:
    """
    Optional second source via `amass enum -passive`.
    Passive-only: no active DNS queries, no brute force — complementary
    to subfinder's source set, not a duplicate of it.
    """
    tool = cfg["tools"]["amass"]
    timeout = cfg.get("subfinder", {}).get("timeout_per_wildcard", 900)

    cmd = [tool, "enum", "-passive", "-d", base, "-nocolor", "-timeout", "10"]
    res = runner.run("scope", f"*.{base}", cmd, timeout=timeout)

    meta = {
        "tool": "amass",
        "cmd": cmd,
        "ok": res.ok,
        "duration": res.duration,
        "error": res.error,
        "raw_lines": 0,
    }
    if not res.ok:
        return [], meta

    lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
    meta["raw_lines"] = len(lines)

    hosts = []
    for line in lines:
        # amass passive output is one hostname per line, no decoration
        h = normalize_domain(line)
        if h and is_valid_domain(h):
            hosts.append(h)
    return dedupe_preserve_order(hosts), meta


def _run_dns_bruteforce(
    runner: Runner,
    base: str,
    cfg: dict,
    wordlist: Path,
) -> tuple[list[str], dict]:
    """
    Fallback DNS bruteforce via httpx's `-dns`? No — we use a simple
    approach: `dnsx` if available, else skip. (dnsx is the fast standard
    for DNS bruteforce and pairs naturally with subfinder.)

    Only called when subfinder+amass returned < min_subdomains (see
    _should_run_bruteforce). Brute force is expensive and noisy on the
    target's DNS — we don't run it by default.
    """
    tool = cfg["tools"].get("dnsx", "dnsx")
    timeout = cfg.get("subfinder", {}).get("timeout_per_wildcard", 900)

    if not wordlist.exists():
        return [], {
            "tool": "dnsx",
            "ok": False,
            "error": f"wordlist missing: {wordlist}",
            "raw_lines": 0,
        }

    # dnsx reads subdomains from -l, tries to resolve, emits resolved ones
    # We generate the full candidate list first (wordlist × base)
    candidates = []
    for line in wordlist.read_text(encoding="utf-8", errors="replace").splitlines():
        w = line.strip().lower()
        if not w or w.startswith("#"):
            continue
        candidates.append(f"{w}.{base}")

    # Feed candidates via stdin? dnsx accepts -l file. Use a temp file
    # inside the run dir so we keep the audit trail.
    cand_file = runner.run_dir / "_scope_candidates.txt"
    cand_file.write_text("\n".join(candidates) + "\n")

    cmd = [tool, "-l", str(cand_file), "-silent", "-a", "-resp"]
    res = runner.run("scope", f"*.{base}", cmd, timeout=timeout)

    meta = {
        "tool": "dnsx",
        "cmd": cmd,
        "ok": res.ok,
        "duration": res.duration,
        "error": res.error,
        "raw_lines": 0,
        "candidates": len(candidates),
    }
    if not res.ok:
        return [], meta

    lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
    meta["raw_lines"] = len(lines)

    hosts = []
    for line in lines:
        # dnsx with -resp emits "host [ip]" — take the first token
        h = normalize_domain(line.split()[0] if line.split() else "")
        if h and is_valid_domain(h):
            hosts.append(h)
    return dedupe_preserve_order(hosts), meta


def _should_run_bruteforce(
    discovered_count: int,
    cfg: dict,
) -> bool:
    """Brute force is expensive — only fire when other sources came up thin."""
    if not cfg.get("scope", {}).get("dns_bruteforce", {}).get("enabled", False):
        return False
    threshold = cfg.get("scope", {}).get("dns_bruteforce", {}).get(
        "min_subdomains_to_skip", 20
    )
    return discovered_count < threshold


# -----------------------------------------------------------------------------
# Stage entry point
# -----------------------------------------------------------------------------

def run_stage(
    runner: Runner,
    domains_file: Path,
    run_dir: Path,
    cfg: dict,
    force: bool = False,
) -> Path:
    """
    Run stage 1. Returns path to full_scope.txt.

    Raises FileNotFoundError if domains_file is missing.
    Never raises on tool failures — degraded results are logged and the
    stage returns what it could find (plus provenance in scope_result.json).
    """
    full_scope_path = run_dir / ARTIFACTS["full_scope"]
    result_path = run_dir / ARTIFACTS["scope_result"]
    input_scope_path = run_dir / ARTIFACTS["input_scope"]

    # Idempotent skip
    if full_scope_path.exists() and not force:
        runner.log_event("scope", "all", "skip", reason="output exists",
                         path=str(full_scope_path))
        return full_scope_path

    # --- 1. Read & classify input ------------------------------------------
    raw_lines = _read_domains_file(domains_file)
    wildcards, regular = split_scope_entries(raw_lines)

    if not wildcards and not regular:
        raise ValueError(f"domains file contained no valid entries: {domains_file}")

    # Persist the normalized input scope for provenance
    input_scope_path.write_text(
        "\n".join(wildcards + regular) + "\n",
        encoding="utf-8",
    )

    # --- 2. Expand wildcards ------------------------------------------------
    scope_entries: list[ScopeEntry] = []
    all_hosts: list[str] = []
    suspect_hosts: list[str] = []

    # Allowable bases = every non-wildcard base we're expanding. Used to
    # flag suspect discoveries from third-party sources.
    allowed_bases = (
        [wildcard_base(w) for w in wildcards] + regular
    )

    amass_enabled = cfg.get("scope", {}).get("amass", {}).get("enabled", False)
    bruteforce_enabled = cfg.get("scope", {}).get("dns_bruteforce", {}).get(
        "enabled", False
    )
    bruteforce_wordlist = Path(
        cfg.get("paths", {}).get("wordlists", {}).get("subdomains", "")
    ) if bruteforce_enabled else None

    # Track global metrics across wildcards
    wildcards_processed = 0
    wildcards_failed = 0
    total_discovered_subfinder = 0
    total_discovered_amass = 0
    total_discovered_bruteforce = 0

    for wc in wildcards:
        base = wildcard_base(wc)
        entry = ScopeEntry(
            raw=wc,
            normalized=wc,
            is_wildcard=True,
        )
        discovered: list[str] = []

        # 2a. subfinder
        sf_hosts, sf_meta = _run_subfinder(runner, base, cfg)
        total_discovered_subfinder += len(sf_hosts)
        discovered.extend(sf_hosts)
        entry.expanded.extend(sf_hosts)

        if not sf_meta["ok"]:
            wildcards_failed += 1

        # 2b. amass (optional)
        amass_meta = None
        if amass_enabled:
            am_hosts, amass_meta = _run_amass(runner, base, cfg)
            total_discovered_amass += len(am_hosts)
            # add only ones we don't already have
            new_from_amass = [h for h in am_hosts if h not in discovered]
            discovered.extend(new_from_amass)
            entry.expanded.extend(new_from_amass)

        # 2c. DNS bruteforce fallback (optional, conditional)
        bf_meta = None
        if _should_run_bruteforce(len(discovered), cfg) and bruteforce_wordlist:
            bf_hosts, bf_meta = _run_dns_bruteforce(
                runner, base, cfg, bruteforce_wordlist
            )
            total_discovered_bruteforce += len(bf_hosts)
            new_from_bf = [h for h in bf_hosts if h not in discovered]
            discovered.extend(new_from_bf)
            entry.expanded.extend(new_from_bf)

        # Dedupe entry.expanded (in case overlapping sources)
        entry.expanded = dedupe_preserve_order(entry.expanded)

        # Flag suspects: anything that came back but doesn't match our base
        for h in entry.expanded:
            if not _is_in_scope(h, allowed_bases):
                suspect_hosts.append(h)

        all_hosts.extend(discovered)
        scope_entries.append(entry)
        wildcards_processed += 1

        runner.log_event(
            "scope", wc, "expanded",
            base=base,
            discovered_total=len(entry.expanded),
            subfinder=len(sf_hosts),
            amass=(amass_meta["raw_lines"] if amass_meta else 0),
            bruteforce=(bf_meta["raw_lines"] if bf_meta else 0),
        )

    # --- 3. Add literal (non-wildcard) hosts -------------------------------
    for host in regular:
        entry = ScopeEntry(
            raw=host,
            normalized=host,
            is_wildcard=False,
        )
        all_hosts.append(host)
        scope_entries.append(entry)

    # --- 4. Final normalize / filter / dedupe ------------------------------
    # Filter to valid domains, dedupe, sort for deterministic output.
    cleaned = []
    for h in all_hosts:
        n = normalize_domain(h)
        if n and is_valid_domain(n):
            cleaned.append(n)

    final_hosts = sorted(dedupe_preserve_order(cleaned))

    # --- 5. Write full_scope.txt (the stage 2 contract) --------------------
    full_scope_path.write_text(
        "\n".join(final_hosts) + "\n",
        encoding="utf-8",
    )

    # --- 6. Write scope_result.json (full provenance) ----------------------
    result = ScopeResult(
        domains_file=str(domains_file),
        input_scope=scope_entries,
        full_scope=final_hosts,
    )

    # Enrich the JSON with metrics that don't live on the schema (keep
    # ScopeResult generic; provenance detail rides alongside).
    result_dict = result.model_dump()
    result_dict["metrics"] = {
        "wildcards_input": len(wildcards),
        "regular_input": len(regular),
        "wildcards_processed": wildcards_processed,
        "wildcards_failed": wildcards_failed,
        "discovered_subfinder": total_discovered_subfinder,
        "discovered_amass": total_discovered_amass,
        "discovered_bruteforce": total_discovered_bruteforce,
        "full_scope_total": len(final_hosts),
        "suspect_hosts": dedupe_preserve_order(suspect_hosts),
    }
    result_path.write_text(json.dumps(result_dict, indent=2), encoding="utf-8")

    # --- 7. Summary log -----------------------------------------------------
    runner.log_event(
        "scope", "all", "complete",
        wildcards=len(wildcards),
        regular=len(regular),
        full_scope=len(final_hosts),
        suspects=len(suspect_hosts),
        output=str(full_scope_path),
    )

    return full_scope_path
