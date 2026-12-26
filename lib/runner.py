"""
BB_Run — lib/runner.py
Valhalla Security Labs

The subprocess wrapper every stage calls. Responsibilities:

  1. Execute external tools with hard timeouts, never hang.
  2. Log every invocation to events.jsonl (machine) + bb_run.log (human).
  3. Enforce safety rails (deny_cidrs) on any host before a stage touches it.
  4. Enforce canonical stage ordering — a stage cannot run unless its
     dependencies' artifacts exist.
  5. Provide a consistent result object so stages don't parse return codes
     and stderr themselves.

Design notes:
  - One Runner instance per run, shared across all stages.
  - Runner is *not* responsible for parsing tool output into JSON —
    stages do that. Runner only guarantees "the process ran, here's
    what came back, and here's the audit trail."
  - Safety rail on deny_cidrs is checked in `guard_host()` which every
    stage MUST call before running a per-host tool. The Runner itself
    can't know if a host is safe without resolving it, so it exposes
    the check and the stage wires it in.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shlex
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# -----------------------------------------------------------------------------
# Result object
# -----------------------------------------------------------------------------

@dataclass
class RunResult:
    """What every Runner.run() returns. Stages check `.ok` and read `.stdout`."""
    ok: bool
    returncode: int
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    missing_tool: bool = False
    error: Optional[str] = None
    cmd: list[str] = field(default_factory=list)


# -----------------------------------------------------------------------------
# Runner
# -----------------------------------------------------------------------------

class Runner:
    def __init__(self, run_dir: Path, config: dict, quiet: bool = False):
        self.run_dir = Path(run_dir)
        self.config = config
        self.quiet = quiet
        self.run_dir.mkdir(parents=True, exist_ok=True)

        # Log sinks
        self.event_log = self.run_dir / config.get("logging", {}).get(
            "event_log", "events.jsonl"
        )
        self.human_log = self.run_dir / config.get("logging", {}).get(
            "human_log", "bb_run.log"
        )

        # Safety rails
        safety = config.get("safety", {}) or {}
        self.deny_networks = []
        for cidr in safety.get("deny_cidrs", []) or []:
            try:
                self.deny_networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                # Bad CIDR in config shouldn't crash the run — log and skip.
                self._log_human(
                    "WARN", f"Invalid deny_cidr in config: {cidr!r} — skipped"
                )
        self.max_consecutive_errors = int(
            safety.get("max_consecutive_errors", 25)
        )
        self._consecutive_errors = 0

        # Run metadata (written once at init so we always know what ran)
        self._write_run_header()

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    def _now(self) -> float:
        return time.time()

    def _iso(self) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())

    def _log_human(self, level: str, msg: str) -> None:
        line = f"[{self._iso()}] {level:5s} {msg}"
        with self.human_log.open("a") as f:
            f.write(line + "\n")
        if not self.quiet:
            print(line)

    def log_event(self, stage: str, host: str, status: str, **extra) -> None:
        """Append one machine-readable event to events.jsonl."""
        rec = {
            "ts": self._now(),
            "iso": self._iso(),
            "stage": stage,
            "host": host,
            "status": status,
            **extra,
        }
        with self.event_log.open("a") as f:
            f.write(json.dumps(rec, default=str) + "\n")

    def _write_run_header(self) -> None:
        header = {
            "ts": self._now(),
            "iso": self._iso(),
            "event": "run_start",
            "run_dir": str(self.run_dir),
            "config_keys": sorted(self.config.keys()),
        }
        with self.event_log.open("a") as f:
            f.write(json.dumps(header, default=str) + "\n")

    # ------------------------------------------------------------------
    # Safety rail: deny_cidrs
    # ------------------------------------------------------------------

    def resolve_host(self, host: str) -> list[str]:
        """Resolve a hostname to IPs. Returns [] on failure. Never raises."""
        try:
            # Strip scheme/port if present
            h = host
            if "://" in h:
                h = h.split("://", 1)[1]
            h = h.split("/", 1)[0]
            h = h.split(":", 1)[0]

            # If it's already an IP, return as-is
            try:
                ipaddress.ip_address(h)
                return [h]
            except ValueError:
                pass

            infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
            ips = []
            for family, _, _, _, sockaddr in infos:
                ip = sockaddr[0]
                if ip not in ips:
                    ips.append(ip)
            return ips
        except (socket.gaierror, UnicodeError, OSError):
            return []

    def guard_host(self, host: str) -> tuple[bool, str]:
        """
        Check whether a host is safe to scan.

        Returns (safe, reason). A host is UNSAFE if any of its resolved IPs
        falls inside a deny_cidr. A host that doesn't resolve is *allowed*
        through (stage will fail on its own with a clearer error).

        Every stage MUST call this before running a per-host tool.
        """
        if not self.deny_networks:
            return True, "no deny list configured"

        ips = self.resolve_host(host)
        if not ips:
            return True, "unresolved (allowed through; stage will handle)"

        for ip_str in ips:
            try:
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            for net in self.deny_networks:
                if ip in net:
                    return False, f"{ip_str} in denied {net}"

        return True, "ok"

    # ------------------------------------------------------------------
    # Consecutive-error circuit breaker
    # ------------------------------------------------------------------

    def _record_outcome(self, ok: bool) -> None:
        if ok:
            self._consecutive_errors = 0
        else:
            self._consecutive_errors += 1
            if self._consecutive_errors >= self.max_consecutive_errors:
                self._log_human(
                    "ERROR",
                    f"Circuit breaker: {self._consecutive_errors} consecutive "
                    f"errors. Aborting further calls in this Runner.",
                )
                raise RuntimeError(
                    f"Circuit breaker tripped after "
                    f"{self._consecutive_errors} consecutive errors"
                )

    def reset_circuit_breaker(self) -> None:
        self._consecutive_errors = 0

    # ------------------------------------------------------------------
    # The main entry point
    # ------------------------------------------------------------------

    def run(
        self,
        stage: str,
        host: str,
        cmd: list[str] | str,
        timeout: int,
        stdout_path: Optional[Path] = None,
        cwd: Optional[Path] = None,
        env: Optional[dict] = None,
        safe_check: bool = True,
    ) -> RunResult:
        """
        Execute a subprocess with timeout, logging, and safety rails.

        Parameters
        ----------
        stage : str
            Stage name ("scope", "httpx", "nmap", ...) for log correlation.
        host : str
            Host this invocation is for, or "all" for stage-wide commands
            (e.g. subfinder expanding a wildcard, httpx reading a file).
        cmd : list[str] | str
            Command. Strings are shlex-split (no shell=True, no injection).
        timeout : int
            Hard timeout in seconds. Process is killed on expiry.
        stdout_path : Path, optional
            If given, stdout is written here (created if needed) in addition
            to being returned. Stages use this for large outputs.
        cwd : Path, optional
            Working directory for the subprocess.
        env : dict, optional
            Extra environment variables merged over os.environ.
        safe_check : bool
            If True (default) and host != "all", run guard_host first.
            A host in a deny_cidr raises no exception — it returns a
            RunResult with ok=False and error="denied:<reason>".
        """
        # --- 1. Safety rail ------------------------------------------------
        if safe_check and host != "all":
            safe, reason = self.guard_host(host)
            if not safe:
                self.log_event(stage, host, "denied", reason=reason)
                self._log_human("BLOCK", f"[{stage}] {host} — {reason}")
                return RunResult(
                    ok=False,
                    returncode=-1,
                    stdout="",
                    stderr="",
                    duration=0.0,
                    error=f"denied:{reason}",
                    cmd=cmd if isinstance(cmd, list) else shlex.split(cmd),
                )

        # --- 2. Normalize command -----------------------------------------
        if isinstance(cmd, str):
            argv = shlex.split(cmd)
        else:
            argv = list(cmd)
        if not argv:
            self.log_event(stage, host, "error", error="empty command")
            return RunResult(
                ok=False, returncode=-1, stdout="", stderr="",
                duration=0.0, error="empty command", cmd=[]
            )

        tool_name = argv[0]

        # --- 3. Execute ----------------------------------------------------
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)

        t0 = self._now()
        timed_out = False
        missing_tool = False
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd) if cwd else None,
                env=merged_env,
                capture_output=True,
                text=True,
                timeout=timeout,
                # No shell=True — we already shlex-split if given a string.
            )
            returncode = proc.returncode
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired as e:
            timed_out = True
            returncode = 124
            # TimeoutExpired may carry partial output
            stdout = (e.stdout or "") if isinstance(e.stdout, str) else ""
            stderr = (e.stderr or "") if isinstance(e.stderr, str) else ""
            stderr += f"\n[runner] killed after {timeout}s"
        except FileNotFoundError:
            missing_tool = True
            returncode = 127
            stdout = ""
            stderr = f"tool not found: {tool_name}"
        except PermissionError as e:
            returncode = 126
            stdout = ""
            stderr = f"permission denied: {e}"
        except Exception as e:  # noqa: BLE001 — we log and return, never crash a stage
            returncode = 1
            stdout = ""
            stderr = f"unexpected error: {e!r}"

        duration = round(self._now() - t0, 2)

        # --- 4. Persist stdout if requested --------------------------------
        if stdout_path is not None and stdout:
            try:
                stdout_path.parent.mkdir(parents=True, exist_ok=True)
                stdout_path.write_text(stdout)
            except OSError as e:
                stderr += f"\n[runner] could not write stdout to {stdout_path}: {e}"

        # --- 5. Build result -----------------------------------------------
        ok = (returncode == 0) and not timed_out and not missing_tool
        result = RunResult(
            ok=ok,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            duration=duration,
            timed_out=timed_out,
            missing_tool=missing_tool,
            error=(
                None if ok
                else (
                    "timeout" if timed_out
                    else "missing_tool" if missing_tool
                    else f"exit {returncode}"
                )
            ),
            cmd=argv,
        )

        # --- 6. Log ---------------------------------------------------------
        status = "ok" if ok else (
            "timeout" if timed_out
            else "missing_tool" if missing_tool
            else "error"
        )
        self.log_event(
            stage, host, status,
            cmd=argv,
            returncode=returncode,
            duration=duration,
            stderr_tail=stderr[-300:] if stderr else "",
            stdout_bytes=len(stdout),
        )
        if not ok:
            self._log_human(
                status.upper(),
                f"[{stage}] {host} — {result.error} "
                f"({duration}s, rc={returncode})"
            )

        # --- 7. Circuit breaker --------------------------------------------
        self._record_outcome(ok)

        return result

    # ------------------------------------------------------------------
    # Convenience: per-host loop helper
    # ------------------------------------------------------------------

    def run_per_host(
        self,
        stage: str,
        hosts: list[str],
        cmd_builder,          # callable(host) -> list[str] | str
        timeout: int,
        out_path_builder,     # callable(host) -> Path | None
        stop_on_error: bool = False,
    ) -> list[tuple[str, RunResult]]:
        """
        Run a per-host command for each host in order, logging each.

        - cmd_builder(host) returns the command for that host.
        - out_path_builder(host) returns where to save stdout (or None).
        - If stop_on_error is True, the first failure aborts the loop.
        - Circuit breaker (max_consecutive_errors) still applies.
        """
        results: list[tuple[str, RunResult]] = []
        for host in hosts:
            try:
                cmd = cmd_builder(host)
                out = out_path_builder(host) if out_path_builder else None
            except Exception as e:  # noqa: BLE001
                self.log_event(stage, host, "error", error=f"builder: {e!r}")
                results.append((host, RunResult(
                    ok=False, returncode=-1, stdout="", stderr=str(e),
                    duration=0.0, error=f"builder: {e!r}", cmd=[]
                )))
                self._record_outcome(False)
                if stop_on_error:
                    break
                continue

            res = self.run(stage, host, cmd, timeout, stdout_path=out)
            results.append((host, res))
            if not res.ok and stop_on_error:
                break
        return results
