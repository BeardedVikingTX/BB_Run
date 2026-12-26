"""
BB_Run — lib/schema.py
Valhalla Security Labs

Pydantic models for every artifact that flows through the pipeline.

Why pydantic and not plain dataclasses:
  1. Validation on construction — a stage that emits a malformed record
     fails loudly at the source, not silently three stages later.
  2. JSON serialization is free (model_dump / model_dump_json), and
     round-trip (model_validate_json) is the contract between stages.
  3. Field-level types mean the JSON files on disk are self-documenting.

Contract between stages (this is the load-bearing part):
  full_scope.txt    -> list[str]           (one domain per line)
  live_scope.json   -> list[LiveHost]
  nmap/<host>.json  -> NmapResult
  ffuf/<host>.json  -> FfufResult
  nikto/<host>.json -> NiktoResult
  nuclei/<host>.jsonl -> list[NucleiFinding]
  zap/<host>.json   -> ZapResult
  events.jsonl      -> list[EventRecord] (already emitted by Runner)

Install:  pip install pydantic
"""

from __future__ import annotations

import time
from typing import Any, Optional
from pydantic import BaseModel, Field, field_validator


# -----------------------------------------------------------------------------
# Base
# -----------------------------------------------------------------------------

class Artifact(BaseModel):
    """Common fields every per-host artifact carries."""
    model_config = {"extra": "allow"}  # tolerate upstream tool additions

    host: str
    generated_at: float = Field(default_factory=time.time)
    generated_iso: str = Field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S")
    )

    @field_validator("host", mode="before")
    @classmethod
    def _strip_host(cls, v: Any) -> str:
        if v is None:
            return ""
        return str(v).strip().lower().rstrip(".")


# -----------------------------------------------------------------------------
# Stage 1 — Scope
# -----------------------------------------------------------------------------

class ScopeEntry(BaseModel):
    """One line from input scope + how it was resolved."""
    model_config = {"extra": "allow"}

    raw: str                        # as typed in domains.txt, e.g. "*.example.com"
    normalized: str                 # lowercased, scheme-stripped, dot-stripped
    is_wildcard: bool = False
    expanded: list[str] = Field(default_factory=list)   # subfinder results

    @field_validator("normalized", mode="before")
    @classmethod
    def _norm(cls, v: str) -> str:
        return str(v).strip().lower().rstrip(".")


class ScopeResult(BaseModel):
    model_config = {"extra": "allow"}

    domains_file: str
    input_scope: list[ScopeEntry] = Field(default_factory=list)
    full_scope: list[str] = Field(default_factory=list)  # deduped, sorted
    generated_at: float = Field(default_factory=time.time)


# -----------------------------------------------------------------------------
# Stage 2 — httpx / live hosts
# -----------------------------------------------------------------------------

class LiveHost(BaseModel):
    """One live host from httpx -json output."""
    model_config = {"extra": "allow"}

    # httpx always emits these on success:
    url: str
    status_code: Optional[int] = None
    title: Optional[str] = None
    final_url: Optional[str] = None

    # Optional, depending on flags:
    input: Optional[str] = None          # original URL before redirects
    host: Optional[str] = None           # hostname
    port: Optional[str] = None
    scheme: Optional[str] = None         # "http" | "https"
    webserver: Optional[str] = None
    content_length: Optional[int] = None
    content_type: Optional[str] = None
    location: Optional[str] = None       # Location header on 3xx

    # -tech-detect
    tech: list[str] = Field(default_factory=list)

    # -cdn
    cdn_name: Optional[str] = None
    cdn_type: Optional[str] = None

    # -cname / -ip
    cname: list[str] = Field(default_factory=list)
    host_ip: Optional[str] = None        # httpx uses "host" for IP; we alias

    # -tls-grab
    tls_subject_cn: Optional[str] = None
    tls_issuer: Optional[str] = None
    tls_expiry: Optional[str] = None

    # -favicon
    favicon_hash: Optional[str] = None

    # pipeline bookkeeping
    first_seen: float = Field(default_factory=time.time)

    @field_validator("url", mode="before")
    @classmethod
    def _norm_url(cls, v: str) -> str:
        s = str(v).strip()
        if not s:
            return ""
        if "://" not in s:
            s = "https://" + s
        return s

    @field_validator("status_code", mode="before")
    @classmethod
    def _norm_code(cls, v: Any) -> Optional[int]:
        if v is None or v == "":
            return None
        try:
            return int(v)
        except (TypeError, ValueError):
            return None


# -----------------------------------------------------------------------------
# Stage 3 — Nmap
# -----------------------------------------------------------------------------

class NmapPort(BaseModel):
    model_config = {"extra": "allow"}

    port: int
    protocol: str                    # "tcp" | "udp"
    state: str                       # "open" | "closed" | "filtered"
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    scripts: dict[str, str] = Field(default_factory=dict)  # script id -> output


class NmapResult(Artifact):
    """Per-host nmap result. One per unique IP (cached by IP)."""
    model_config = {"extra": "allow"}

    ip: str = ""
    hostname: Optional[str] = None
    os_matches: list[str] = Field(default_factory=list)
    ports: list[NmapPort] = Field(default_factory=list)
    raw_xml_path: Optional[str] = None   # where the -oX output lives

    @property
    def open_ports(self) -> list[NmapPort]:
        return [p for p in self.ports if p.state == "open"]


# -----------------------------------------------------------------------------
# Stage 4 — ffuf + katana
# -----------------------------------------------------------------------------

class FfufHit(BaseModel):
    model_config = {"extra": "allow"}

    url: str
    status: int
    length: Optional[int] = None
    words: Optional[int] = None
    lines: Optional[int] = None
    content_type: Optional[str] = None
    redirect_location: Optional[str] = None
    duration: Optional[float] = None
    resultfile: Optional[str] = None


class KatanaUrl(BaseModel):
    """One URL harvested by katana."""
    model_config = {"extra": "allow"}

    url: str
    method: str = "GET"
    status: Optional[int] = None
    source: Optional[str] = None     # which page this came from
    depth: Optional[int] = None


class FfufResult(Artifact):
    """Per-host ffuf + crawl result. This is the URL inventory for stages 5-7."""
    model_config = {"extra": "allow"}

    base_url: str = ""
    hits: list[FfufHit] = Field(default_factory=list)
    crawled_urls: list[KatanaUrl] = Field(default_factory=list)
    # discovered query parameters, deduped
    parameters: list[str] = Field(default_factory=list)
    # deduped list of every URL (hits + crawled) — this is what stages 5-7 read
    all_urls: list[str] = Field(default_factory=list)

    # handy derived view
    @property
    def total_urls(self) -> int:
        return len(self.all_urls)


# -----------------------------------------------------------------------------
# Stage 5 — Nikto
# -----------------------------------------------------------------------------

class NiktoFinding(BaseModel):
    model_config = {"extra": "allow"}

    id: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None
    msg: Optional[str] = None
    references: Optional[str] = None


class NiktoResult(Artifact):
    model_config = {"extra": "allow"}

    base_url: str = ""
    findings: list[NiktoFinding] = Field(default_factory=list)
    scan_duration_seconds: Optional[float] = None
    raw_output_path: Optional[str] = None


# -----------------------------------------------------------------------------
# Stage 6 — Nuclei
# -----------------------------------------------------------------------------

class NucleiFinding(BaseModel):
    """One JSONL line from nuclei -jsonl."""
    model_config = {"extra": "allow"}

    template_id: Optional[str] = None
    template_path: Optional[str] = None
    info_name: Optional[str] = None
    severity: Optional[str] = None         # info|low|medium|high|critical
    host: Optional[str] = None
    matched_at: Optional[str] = None
    type: Optional[str] = None             # http, dns, file, ...
    matcher_name: Optional[str] = None
    extracted_results: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    timestamp: Optional[str] = None

    # nuclei nests most metadata under "info" — we normalize it flat,
    # so this preserves the raw object for anything we don't model.
    raw: dict[str, Any] = Field(default_factory=dict)


# -----------------------------------------------------------------------------
# Stage 7 — ZAP
# -----------------------------------------------------------------------------

class ZapAlert(BaseModel):
    model_config = {"extra": "allow"}

    plugin_id: Optional[str] = None
    alert: Optional[str] = None
    name: Optional[str] = None
    risk: Optional[str] = None             # Informational|Low|Medium|High
    confidence: Optional[str] = None
    url: Optional[str] = None
    method: Optional[str] = None
    param: Optional[str] = None
    attack: Optional[str] = None
    evidence: Optional[str] = None
    description: Optional[str] = None
    solution: Optional[str] = None
    reference: Optional[str] = None
    cwe_id: Optional[int] = None
    wasc_id: Optional[int] = None


class ZapResult(Artifact):
    model_config = {"extra": "allow"}

    base_url: str = ""
    alerts: list[ZapAlert] = Field(default_factory=list)
    scan_duration_seconds: Optional[float] = None
    raw_report_path: Optional[str] = None


# -----------------------------------------------------------------------------
# Event record (mirrors what Runner.log_event writes)
# -----------------------------------------------------------------------------

class EventRecord(BaseModel):
    model_config = {"extra": "allow"}

    ts: float
    iso: str
    stage: str
    host: str
    status: str
    cmd: Optional[list[str]] = None
    returncode: Optional[int] = None
    duration: Optional[float] = None
    error: Optional[str] = None


# -----------------------------------------------------------------------------
# Artifact registry — used by bb_run.py to locate & load stage outputs
# -----------------------------------------------------------------------------

# Filename patterns (relative to run_dir). Stages reference these; no
# magic strings in stage code.
ARTIFACTS = {
    "scope_result":      "scope_result.json",
    "input_scope":       "input_scope.txt",
    "full_scope":        "full_scope.txt",
    "live_scope":        "live_scope.json",
    "nmap_dir":          "nmap",
    "ffuf_dir":          "ffuf",
    "nikto_dir":         "nikto",
    "nuclei_dir":        "nuclei",
    "zap_dir":           "zap",
    "events":            "events.jsonl",
    "human_log":         "bb_run.log",
}


def nmap_path(run_dir, host: str):
    from pathlib import Path
    return Path(run_dir) / ARTIFACTS["nmap_dir"] / f"{host}.json"


def ffuf_path(run_dir, host: str):
    from pathlib import Path
    return Path(run_dir) / ARTIFACTS["ffuf_dir"] / f"{host}.json"


def nikto_path(run_dir, host: str):
    from pathlib import Path
    return Path(run_dir) / ARTIFACTS["nikto_dir"] / f"{host}.json"


def nuclei_path(run_dir, host: str):
    from pathlib import Path
    return Path(run_dir) / ARTIFACTS["nuclei_dir"] / f"{host}.jsonl"


def zap_path(run_dir, host: str):
    from pathlib import Path
    return Path(run_dir) / ARTIFACTS["zap_dir"] / f"{host}.json"
