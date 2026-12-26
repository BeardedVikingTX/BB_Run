"""
BB_Run — stages/stage07_zap.py
Valhalla Security Labs

Stage 7: OWASP ZAP authenticated scanning via the Automation Framework.

Input :  live_scope.json          (from stage 2 — array of LiveHost)
         ffuf/<host>.json         (from stage 4 — URL inventory, optional seed)
Output:  zap/<host>.json          (ZAP JSON report per host)
         zap/<host>_plan.yaml     (the generated automation plan — audit trail)
         zap/<host>_session/      (ZAP session dir per host)
         zap_result.json          (provenance)

Tools:   zaproxy / zap.sh (-cmd -autorun)

Architecture:
  Per host, generate an Automation Framework YAML plan with:
    - env.contexts: URL scope + form-based authentication + user creds
    - jobs: spider -> passiveScan-wait -> activeScan -> report
  Run: zap.sh -cmd -autorun <plan.yaml>

  Auth: form-based by default (loginPageUrl + loginRequestData +
  username/password params + loggedIn/loggedOut regex). If the target
  needs a pre-registered account, that account must exist BEFORE this
  stage runs — see `ensure_account()` hook below.

Registration/verification is NOT done by ZAP. It's a pre-scan step
(see `_ensure_account` stub) that must be implemented per-target.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Optional

from lib.normalize import normalize_url, url_host
from lib.runner import Runner
from lib.schema import ZapResult, ZapAlert, ARTIFACTS, zap_path


# -----------------------------------------------------------------------------
# Plan generation
# -----------------------------------------------------------------------------

def _build_automation_plan(
    host: str,
    base_url: str,
    plan_path: Path,
    report_path: Path,
    session_dir: Path,
    cfg: dict,
    seed_urls: Optional[list[str]] = None,
) -> dict:
    """
    Build the ZAP Automation Framework YAML plan for one host.

    Returns the plan as a dict (caller writes it as YAML).
    """
    zap_cfg = cfg.get("zap", {})
    auth_cfg = zap_cfg.get("authentication", {}) or {}
    rate_cfg = cfg.get("rate", {})

    # --- Context with authentication ---------------------------------------
    context = {
        "name": f"bb_run_{host}",
        "urls": [base_url],
        "includePaths": [f"{base_url.rstrip('/')}.*"],
        # Exclude logout paths — active scan will click them and kill its
        # own session [citation:1][citation:13]
        "excludePaths": [
            f"{base_url.rstrip('/')}/logout.*",
            f"{base_url.rstrip('/')}/signout.*",
            f"{base_url.rstrip('/')}/sign-out.*",
        ],
    }

    auth_method = auth_cfg.get("method", "form")

    if auth_method == "form" and auth_cfg.get("enabled", False):
        # Form-based authentication
        login_url = auth_cfg.get("login_page_url", f"{base_url.rstrip('/')}/login")
        login_data = auth_cfg.get(
            "login_request_data",
            "username={%username%}&password={%password%}",
        )
        user_param = auth_cfg.get("username_parameter", "username")
        pass_param = auth_cfg.get("password_parameter", "password")

        context["authentication"] = {
            "method": "form",
            "parameters": {
                "loginPageUrl": login_url,
                "loginRequestData": login_data,
                "usernameParameter": user_param,
                "passwordParameter": pass_param,
            },
            "verification": {
                "method": "response",
                "loggedInRegex": auth_cfg.get("logged_in_regex", "Logout|Sign Out|Dashboard"),
                "loggedOutRegex": auth_cfg.get("logged_out_regex", "Login|Sign In"),
            },
        }
        context["sessionManagement"] = {"method": "cookie"}
        context["users"] = [{
            "name": auth_cfg.get("username", "bb_run_user"),
            "credentials": {
                "username": auth_cfg.get("username", ""),
                "password": auth_cfg.get("password", ""),
            },
        }]
    elif auth_method == "browser" and auth_cfg.get("enabled", False):
        # Browser-based auth (headless browser drives the login form) [citation:2]
        context["authentication"] = {
            "method": "browser",
            "parameters": {
                "loginPageUrl": auth_cfg.get(
                    "login_page_url", f"{base_url.rstrip('/')}/login"
                ),
            },
        }
        context["users"] = [{
            "name": auth_cfg.get("username", "bb_run_user"),
            "credentials": {
                "username": auth_cfg.get("username", ""),
                "password": auth_cfg.get("password", ""),
            },
        }]

    # --- Jobs --------------------------------------------------------------
    jobs = []

    # 1. Spider (classic)
    spider_params = {
        "maxDuration": zap_cfg.get("spider", {}).get("max_duration_minutes", 5),
        "maxDepth": zap_cfg.get("spider", {}).get("max_depth", 5),
        "maxChildren": zap_cfg.get("spider", {}).get("max_children", 0),
        "acceptCookies": True,
        "requestWaitTime": 200,
    }
    jobs.append({"type": "spider", "parameters": spider_params})

    # 2. Ajax/Client spider for JS-heavy apps (SPAs) — critical for
    #    social media sites like mycitadel.lol [citation:13]
    if zap_cfg.get("ajax_spider", {}).get("enabled", True):
        jobs.append({
            "type": "spiderAjax",
            "parameters": {
                "maxDuration": zap_cfg.get("ajax_spider", {}).get(
                    "max_duration_minutes", 3
                ),
                "browserId": zap_cfg.get("ajax_spider", {}).get(
                    "browser", "chrome-headless"
                ),
            },
        })

    # 3. Passive scan wait
    jobs.append({
        "type": "passiveScan-wait",
        "parameters": {
            "maxDuration": zap_cfg.get("passive_wait", {}).get(
                "max_duration_minutes", 10
            ),
        },
    })

    # 4. Active scan (the actual attacks)
    if zap_cfg.get("active_scan", {}).get("enabled", True):
        jobs.append({
            "type": "activeScan",
            "parameters": {
                "policy": zap_cfg.get("active_scan", {}).get(
                    "policy", "Default Policy"
                ),
                "maxScanDurationInMins": zap_cfg.get("active_scan", {}).get(
                    "max_duration_minutes", 30
                ),
                "maxRuleDurationInMins": zap_cfg.get("active_scan", {}).get(
                    "max_rule_duration_minutes", 5
                ),
                "threadPerHost": rate_cfg.get("zap_threads_per_host", 2),
                "delayInMs": rate_cfg.get("zap_delay_ms", 0),
            },
        })

    # 5. Report (JSON) — the machine-readable artifact
    jobs.append({
        "type": "report",
        "parameters": {
            "template": "traditional-json",
            "reportFile": str(report_path),
            "reportTitle": f"BB_Run ZAP Report — {host}",
        },
    })

    # --- Assemble plan -----------------------------------------------------
    plan = {
        "env": {
            "contexts": [context],
            "parameters": {
                "failOnError": True,
                "progressToStdout": True,
            },
        },
        "jobs": jobs,
    }

    return plan


# -----------------------------------------------------------------------------
# ZAP report parsing
# -----------------------------------------------------------------------------

def _parse_zap_json(json_path: Path, host: str) -> list[ZapAlert]:
    """
    Parse ZAP's traditional-json report into ZapAlert objects.

    ZAP JSON report shape:
      {
        "site": [
          {
            "alerts": [
              {"pluginid": "40012", "alert": "Cross Site Scripting",
               "riskdesc": "High (High)", "confidence": "High",
               "url": "...", "param": "...", "attack": "...",
               "evidence": "...", "description": "...", "solution": "...",
               "reference": "...", "cweid": "79", "wascid": "8"},
              ...
            ]
          }
        ]
      }
    """
    if not json_path.exists():
        return []

    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []

    alerts: list[ZapAlert] = []
    sites = data.get("site") or []
    if not isinstance(sites, list):
        return []

    for site in sites:
        if not isinstance(site, dict):
            continue
        for a in site.get("alerts") or []:
            if not isinstance(a, dict):
                continue

            # riskdesc is "High (High)" — extract the risk level
            riskdesc = str(a.get("riskdesc", ""))
            risk = riskdesc.split(" (")[0] if " (" in riskdesc else riskdesc

            # cweid / wascid may be string or int
            cwe = a.get("cweid")
            wasc = a.get("wascid")
            try:
                cwe = int(cwe) if cwe is not None else None
            except (TypeError, ValueError):
                cwe = None
            try:
                wasc = int(wasc) if wasc is not None else None
            except (TypeError, ValueError):
                wasc = None

            alerts.append(ZapAlert(
                plugin_id=str(a.get("pluginid")) if a.get("pluginid") else None,
                alert=a.get("alert"),
                name=a.get("name"),
                risk=risk or None,
                confidence=a.get("confidence"),
                url=a.get("url"),
                method=a.get("method"),
                param=a.get("param"),
                attack=a.get("attack"),
                evidence=a.get("evidence"),
                description=a.get("description"),
                solution=a.get("solution"),
                reference=a.get("reference"),
                cwe_id=cwe,
                wasc_id=wasc,
            ))

    return alerts


# -----------------------------------------------------------------------------
# Pre-scan account hook (registration/login — target-specific)
# -----------------------------------------------------------------------------

def _ensure_account(host: str, base_url: str, cfg: dict, runner: Runner) -> dict:
    """
    HOOK: ensure a working account exists for ZAP to authenticate with.

    ZAP's Automation Framework assumes credentials are VALID. It does not
    register accounts. This hook is where you plug in target-specific
    registration/login logic.

    Current implementation: no-op. Returns status dict.

    To implement for mycitadel.lol:
      1. Inspect the signup form (fields, CSRF tokens, action URL)
      2. POST the registration with bb_run@valhallasecuritylabs.com
      3. Poll IMAP for the verification email (see _poll_imap_verification)
      4. Confirm the account, then return {"ready": True}

    Until this is implemented, ZAP will attempt form login with whatever
    credentials are in config. If they're invalid, auth fails and the
    scan runs unauthenticated (still useful, but misses authenticated
    surfaces).
    """
    auth_cfg = cfg.get("zap", {}).get("authentication", {}) or {}
    if not auth_cfg.get("enabled", False):
        return {"ready": False, "reason": "auth disabled in config"}

    # --- If credentials are already configured and marked valid, use them.
    if auth_cfg.get("credentials_verified", False):
        return {"ready": True, "reason": "credentials pre-verified in config"}

    # --- Otherwise: registration is target-specific, not implemented.
    runner.log_event(
        "zap", host, "auth_not_ready",
        reason="no automatic registration implemented — "
               "configure zap.authentication.credentials_verified: true "
               "after manually creating the account",
    )
    return {
        "ready": False,
        "reason": "automatic registration not implemented — "
                  "create account manually, set credentials in config, "
                  "and set credentials_verified: true",
    }


def _poll_imap_verification(
    imap_host: str,
    imap_port: int,
    username: str,
    password: str,
    subject_contains: str = "verif",
    wait_timeout: int = 120,
    poll_interval: int = 5,
) -> Optional[dict]:
    """
    Poll an IMAP inbox for a verification email and extract links/codes.

    STUB — not wired into the main flow yet. Uses imaplib (stdlib) so no
    extra dependency. For production use, consider `imap_reader` which
    handles auto-detection, OTP extraction, and verification link parsing
    [citation:4].

    Returns {"subject": ..., "links": [...], "otp_codes": [...]} or None.
    """
    import imaplib
    import email
    import re
    from email.header import decode_header

    deadline = time.time() + wait_timeout

    try:
        mail = imaplib.IMAP4_SSL(imap_host, imap_port)
        mail.login(username, password)
        mail.select("INBOX")
    except Exception as e:
        return {"error": f"IMAP connection failed: {e}"}

    try:
        while time.time() < deadline:
            # Search for unseen messages
            status, data = mail.search(None, "UNSEEN")
            if status != "OK":
                time.sleep(poll_interval)
                continue

            for num in (data[0] or b"").split():
                try:
                    _, msg_data = mail.fetch(num, "(RFC822)")
                    raw = msg_data[0][1]
                    msg = email.message_from_bytes(raw)
                except Exception:
                    continue

                subject = ""
                try:
                    decoded = decode_header(msg.get("Subject", ""))
                    subject = " ".join(
                        str(part[0], part[1] or "utf-8")
                        if isinstance(part[0], bytes) else str(part[0])
                        for part in decoded
                    )
                except Exception:
                    subject = str(msg.get("Subject", ""))

                if subject_contains.lower() not in subject.lower():
                    continue

                # Extract body text
                body = ""
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_type() == "text/plain":
                            try:
                                body += part.get_payload(decode=True).decode(
                                    "utf-8", errors="replace"
                                )
                            except Exception:
                                pass
                else:
                    try:
                        body = msg.get_payload(decode=True).decode(
                            "utf-8", errors="replace"
                        )
                    except Exception:
                        pass

                # Extract links
                links = re.findall(
                    r'https?://[^\s<>"\']+', body
                )
                # Extract 5-6 digit OTPs
                otps = re.findall(r'\b\d{5,6}\b', body)

                return {
                    "subject": subject,
                    "links": links,
                    "otp_codes": otps,
                }

            time.sleep(poll_interval)

        return None  # timeout
    finally:
        try:
            mail.logout()
        except Exception:
            pass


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
    Run stage 7. Returns path to zap_result.json (provenance).

    Raises FileNotFoundError if live_scope.json is missing.
    Never raises on per-host tool failure — logs and continues.
    """
    result_path = run_dir / "zap_result.json"
    zap_dir = run_dir / ARTIFACTS["zap_dir"]
    zap_dir.mkdir(parents=True, exist_ok=True)
    plans_dir = zap_dir / "plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    sessions_dir = zap_dir / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Read live_scope -------------------------------------------------
    if not live_scope_path.exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} — "
            f"run stage 2 (httpx) first"
        )

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    if not live_hosts:
        result_path.write_text(json.dumps({"hosts": 0, "reason": "empty live_scope"}))
        runner.log_event("zap", "all", "complete", hosts=0, reason="empty live_scope")
        return result_path

    # --- 2. Config ----------------------------------------------------------
    timeout_per_host = cfg.get("timeouts", {}).get("zap", 3600)
    zap_bin = cfg["tools"].get("zaproxy", "zaproxy")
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

        out_path = zap_path(run_dir, host)

        # Idempotent skip per host
        if out_path.exists() and not force:
            runner.log_event("zap", host, "skip", reason="cached")
            continue

        # Safety rail
        safe, reason = runner.guard_host(host)
        if not safe:
            errors.append({"host": host, "error": f"denied:{reason}"})
            runner.log_event("zap", host, "denied", reason=reason)
            continue

        # --- 3a. Ensure account (hook) -------------------------------------
        auth_status = _ensure_account(host, base_url, cfg, runner)

        # --- 3b. Build plan -------------------------------------------------
        plan_path = plans_dir / f"{host}_plan.yaml"
        report_path = zap_dir / f"{host}.json"
        session_dir = sessions_dir / host.replace(".", "_")
        session_dir.mkdir(parents=True, exist_ok=True)

        plan = _build_automation_plan(
            host, base_url, plan_path, report_path, session_dir, cfg,
        )

        # Write plan as YAML (ZAP requires YAML)
        try:
            import yaml
            plan_path.write_text(
                yaml.safe_dump(plan, sort_keys=False, default_flow_style=False),
                encoding="utf-8",
            )
        except ImportError:
            errors.append({"host": host, "error": "PyYAML not installed"})
            continue

        # --- 3c. Run ZAP ----------------------------------------------------
        # zap.sh -cmd -autorun <plan> — headless, exits when plan completes
        # [citation:1][citation:13]
        cmd = [
            zap_bin,
            "-cmd",
            "-autorun", str(plan_path),
            "-dir", str(session_dir),
        ]

        res = runner.run("zap", host, cmd, timeout=timeout_per_host)

        # --- 3d. Parse report -----------------------------------------------
        alerts = _parse_zap_json(report_path, host)

        # --- 3e. Write per-host artifact ------------------------------------
        result = ZapResult(
            host=host,
            base_url=base_url,
            alerts=alerts,
            scan_duration_seconds=res.duration if res.ok else None,
            raw_report_path=str(report_path) if report_path.exists() else None,
        )
        out_path.write_text(
            json.dumps(result.model_dump(), indent=2),
            encoding="utf-8",
        )

        # Count risks for provenance
        risk_counts: dict[str, int] = {}
        for a in alerts:
            r = a.risk or "unknown"
            risk_counts[r] = risk_counts.get(r, 0) + 1

        processed.append({
            "host": host,
            "alerts": len(alerts),
            "risks": risk_counts,
            "zap_ok": res.ok,
            "duration": res.duration,
            "auth_ready": auth_status.get("ready", False),
        })
        runner.log_event(
            "zap", host, "complete",
            alerts=len(alerts),
            risks=risk_counts,
            zap_ok=res.ok,
            auth_ready=auth_status.get("ready", False),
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

    runner.log_event("zap", "all", "complete",
                     hosts=len(processed), errors=len(errors))

    return result_path
