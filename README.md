<div align="center">

<img src="images/bb_run_banner.jpeg" alt="BB_Run — Valhalla Security Labs" width="100%" />

# ⚔ BB_Run

**Automated Bug Bounty Pipeline & Reconnaissance Orchestrator**

*Forged in Kali Linux by [Valhalla Security Labs](https://valhallasecuritylabs.com)*

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?style=for-the-badge&logo=linux&logoColor=white)](https://www.kali.org/)
[![Stages](https://img.shields.io/badge/Pipeline-8%20Stages-9D4EDD?style=for-the-badge&logo=hackthebox&logoColor=white)](#-the-pipeline)
[![License](https://img.shields.io/badge/License-Restricted%20Source--Available-E8B339?style=for-the-badge&logo=opensourceinitiative&logoColor=white)](LICENSE.md)
[![Status](https://img.shields.io/badge/Status-Active%20Development-3DDC84?style=for-the-badge&logo=statuspage&logoColor=white)](#-roadmap)

[![GitHub](https://img.shields.io/badge/GitHub-BeardedVikingTX-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/BeardedVikingTX)
[![Web](https://img.shields.io/badge/Web-valhallasecuritylabs.com-FF3B5C?style=for-the-badge&logo=googlechrome&logoColor=white)](https://valhallasecuritylabs.com)
[![Social](https://img.shields.io/badge/Social-mycitadel.lol-FF6EC7?style=for-the-badge&logo=mastodon&logoColor=white)](https://mycitadel.lol)

*"Skál — and may your findings be plenty"*

</div>

---

## 📖 What is BB_Run?

**BB_Run** is an end-to-end automated bug bounty pipeline built for Kali Linux. It
orchestrates the entire reconnaissance → discovery → vulnerability auditing workflow
into a single command, with per-stage artifacts, full provenance, live HUD telemetry,
and a Viking-themed terminal experience that makes long recon sessions feel like
less of a slog.

```bash
python3 bb_run.py --domains ~/Desktop/HackerOne/YourProgram/domains.txt
```
That's it. One command runs the entire pipeline in canonical order, from subdomain\
enumeration through SQL injection auditing, and drops structured JSON artifacts into\
a timestamped run directory.

> **⚠️ AUTHORIZATION REQUIRED**\
> This tool performs **active scanning** — real HTTP requests, port scans, payload\
> injection. **Only use it against systems you own or have explicit written\
> authorization to test.** Bug bounty programs (HackerOne, Bugcrowd, Intigriti, etc.)\
> have defined scopes and rules of engagement. Read them. Obey them. Running this\
> against an out-of-scope target is illegal in most jurisdictions. See the\
> Authorization & Legal section below.

* * * * *

#🎬 Showcase
#-----------

<div align="center"> <img src="images/bb_run_running.jpeg" alt="BB_Run running live in Kali Linux" width="100%" /> </div>

#⚡ The Pipeline
#--------------

<div align="center"> <img src="images/bb_run_pipeline.jpeg" alt="BB_Run end-to-end workflow" width="100%" /> </div>

BB_Run executes stages in **canonical order — always**:

```
scope → httpx → nmap → ffuf → nikto → nuclei → zap → sqli
```

`--services` reorders **nothing**. Type them backwards, out of order, or partial — the\
pipeline always runs them in the correct dependency-respecting order.

```
# Typed backwards. Runs httpx first, then nmap (canonical).
python3 bb_run.py --domains domains.txt --services nmap,httpx

# Partial run. Fails loudly if scope hasn't run.
python3 bb_run.py --domains domains.txt --services nmap
# → Dependency error: 'nmap' needs 'httpx' (missing live_scope.json...)
```

| # | Stage | Tool(s) | What it does | Artifact |
| --- | --- | --- | --- | --- |
| 01 | **Scope Expansion** | `subfinder`, `amass`, `dnsx` | Expands `*.example.com` wildcards into full host list. Recursive subdomain discovery. Suspect-host flagging. | `full_scope.txt`, `scope_result.json` |
| 02 | **Live Host Discovery** | `httpx-toolkit` | Probes every host. Tech fingerprinting, TLS cert grab, favicon hash, CDN detect, CNAME, redirect chain. Safety rail blocks private CIDR resolution. | `live_scope.json`, `live_scope_result.json` |
| 03 | **Port & Service Scan** | `nmap` + `nmap2json` | Two-tier model. Tier 1 (default): top-1000 ports, `-sV -sC`, WAF-detect NSE scripts. Tier 2 (opt-in): `-p-` full 65,535 TCP ports with evasion. Cached by IP — 3 subdomains on one IP = one scan. | `nmap/<ip>.json`, `nmap_result.json` |
| 04 | **URL Inventory** | `ffuf` + `katana` | Two-pass fuzzing (directories + files) with auto-calibrate. Katana crawl (`-jc -kf`) harvests JS sources and known files. Extracts query parameter names. | `ffuf/<host>.json`, `ffuf_result.json` |
| 05 | **Nikto Web Scan** | `nikto` | Per-host misconfiguration / sensitive file / server-side finding scanner. `-maxtime` bounded. `-Tuning` from config. `-Add-header` carries research headers. | `nikto/<host>.json`, `nikto_result.json` |
| 06 | **Nuclei Templates** | `nuclei` | Template-driven vulnerability scanning against every URL from stage 4. `-jsonl`, severity filtered, dos/fuzz excluded. Custom header injection. | `nuclei/<host>.jsonl`, `nuclei_result.json` |
| 07 | **ZAP Active Scan** | `zaproxy` (OWASP ZAP) | Automation Framework (`-autorun`) with per-host generated YAML plan. Context + form auth + spider + Ajax spider + passive-wait + active scan + JSON report. | `zap/<host>.json`, `zap_result.json` |
| 08 | **SQL Injection Audit** | Built-in (`sqli_payloads.json`) | Page discovery → form field extraction → URL param injection → response analysis → verification against pattern library → CWE/CRT/severity classification. Stops per page on first confirmed hit. | `sqli/<host>_path_sqli_vulnerability.json`, `sqli_result.json` |

🔥 Why BB_Run is Different
--------------------------

# 🧭 Canonical ordering, zero ambiguity

`--services` accepts any list in any order. The pipeline **always** runs in\
dependency-respecting canonical order. Missing dependency? Loud error, no silent skip.

# 🛡️ Safety rails baked in

Every per-host tool invocation checks `safety.deny_cidrs` first. A wildcard DNS\
mis-resolving to `127.0.0.1` or `10.0.0.0/8` gets **blocked and logged** — the scan\
never touches private infrastructure. A consecutive-error circuit breaker aborts\
runaway stages.

# 💥 Rate limits that respect the program

Every tool is overridden from config, never its aggressive default. `httpx` at\
50t/100rps. `ffuf` at 40t/100rps. `nuclei` at 25c/100rps. `nmap` at `-T4`. `sqli`\
at 1 req/s with `max_requests_per_host` cap. Run while you sleep without getting\
your IP burned.

# 🗂️ Full provenance, every stage

Each stage writes an `events.jsonl` record + a `<stage>_result.json` summary. Every\
finding is traceable to the exact command that ran, the payload sent, the response\
evidence, and the timestamp. Diff two runs and see exactly what's new.

# 🎨 Live HUD + Viking terminal theme

`rich`-powered live status table with runes, per-stage spinners, progress bars, and\
a color-cycling banner. 8 stages, 8 runes, one console.

# ⚙️ Config-driven, no magic numbers

Every path, rate limit, tool binary, timeout, and safety rail lives in `config.yaml`.\
Nothing is hardcoded in stage logic. Per-program tuning without touching code.

* * * * *

# 🛠️ Installation
# ----------------

## Prerequisites

-   **Kali Linux** (tested on 2025–2026 releases) or any Debian-based distro

-   **Python 3.10+**

-   `pip` and `git`

1. Clone
```
git clone https://github.com/BeardedVikingTX/BB_Run.git
cd BB_Run
```
2. Install Python Dependencies
```
pip install rich pydantic pyyaml nmap2json --break-system-packages
```
(_Or use a venv: `python3 -m venv .venv && source .venv/bin/activate && pip install rich pydantic pyyaml nmap2json`_)

3. Install Tooling
```
sudo apt update
sudo apt install -y subfinder amass dnsx httpx-toolkit nmap ffuf katana nikto nuclei zaproxy seclists
```

**Important:** on Kali, `httpx-toolkit` is ProjectDiscovery's `httpx` binary.\
The bare `httpx` package is the **Python HTTP library** — not the recon scanner.\
BB_Run's `config.yaml` defaults to `httpx-toolkit`. Verify with:
```
httpx-toolkit -h 2>&1 | head -3
# Should show: "httpx is a fast and multi-purpose HTTP toolkit..."
```

4. Verify
```
python3 -c "import rich, pydantic, yaml; print('Python deps OK')"
which subfinder httpx-toolkit nmap ffuf katana nikto nuclei zaproxy
```
5. First Run (_Against Your Own Lab Target_)
```
echo "example.com" > /tmp/test_scope.txt
python3 bb_run.py --domains /tmp/test_scope.txt --services scope,httpx

OR RUN EVERYTHING:
python3 bb_run.py --domains /tmp/test_scope.txt
```

If the banner renders and both stages complete with real timings, you're ready.

# 🚀 Usage

## Full pipeline (all 8 stages)
```
python3 bb_run.py --domains ~/Desktop/HackerOne/YourProgram/domains.txt
```

## Selective stages (order preserved automatically)
```
# Just scope + live host discovery
python3 bb_run.py --domains domains.txt --services scope,httpx

# Recon + URL inventory + SQLi audit
python3 bb_run.py --domains domains.txt --services scope,httpx,ffuf,sqli

# Re-run ONLY SQLi against an existing run's artifacts
python3 bb_run.py --domains domains.txt --services sqli --run-dir ./runs/20261225_191449_domains
```
## Force re-run (ignore cached artifacts)
```
python3 bb_run.py --domains domains.txt --force
```
## Plain logging (no HUD)
```
python3 bb_run.py --domains domains.txt --no-hud
```

## CLI Reference
| Flag | Description |
| --- | --- |
| `--domains PATH` | **Required.** Path to `domains.txt` (one entry per line, supports `*.wildcards`, `#` comments) |
| `--services LIST` | Comma-separated stages. Canonical order enforced. Default: all |
| `--config PATH` | Path to config file (default: `config.yaml`) |
| `--run-dir PATH` | Reuse an existing run directory instead of creating a timestamped one |
| `--force` | Re-run stages even if their artifacts exist |
| `--no-hud` | Disable the live HUD, use plain logging |


# 📁 Run Directory Structure
Every run gets its own timestamped directory under `runs/`:
```
runs/20261225_191449_domains/
├── events.jsonl                              # Every command, every stage, machine-readable
├── bb_run.log                                # Human-readable log
├── input_scope.txt                           # Normalized input scope
├── full_scope.txt                            # Expanded host list (stage 1 output)
├── scope_result.json                         # Scope provenance / metrics
├── live_scope.json                           # Live hosts with tech/TLS/CDN metadata
├── live_scope_result.json                    # HTTPX provenance
├── httpx_raw.jsonl                           # Raw httpx JSONL output
├── nmap/
│   └── <ip>.json                             # Per-IP port/service results (cached by IP)
├── nmap_result.json                          # Nmap provenance
├── ffuf/
│   └── <host>.json                           # Per-host URL inventory + parameters
├── ffuf_result.json                          # FFUF/katana provenance
├── nikto/
│   └── <host>.json                           # Per-host Nikto findings
├── nikto_result.json                         # Nikto provenance
├── nuclei/
│   └── <host>.jsonl                          # Per-host Nuclei findings (JSONL)
├── nuclei_result.json                        # Nuclei provenance
├── zap/
│   ├── <host>.json                           # Per-host ZAP alerts
│   └── plans/<host>_plan.yaml                # Generated Automation Framework plan
├── zap_result.json                           # ZAP provenance
├── sqli/
│   └── <host>_path_sqli_vulnerability.json   # Per-host SQLi findings
└── sqli_result.json                          # SQLi provenance
```

**Key design principle:** per-host, per-stage artifacts. Never one mega-file.
Any stage's output can be inspected or re-fed into another tool in isolation.

# 🔧 Configuration
All knobs live in `config.yaml`:
```
paths:
  seclists: /usr/share/seclists
  wordlists:
    ffuf_dirs: .../raft-large-directories.txt
    ffuf_files: .../raft-large-files.txt
  runs_dir: ./runs

tools:
  subfinder: subfinder
  httpx: httpx-toolkit          # ⚠️ NOT the Python httpx library
  nmap: nmap
  ffuf: ffuf
  katana: katana
  nikto: nikto
  nuclei: nuclei
  zaproxy: zaproxy

http:
  headers:
    # Program-required research header. Add once, all HTTP stages pick it up.
    # X-HackerOne-Research: beardedvikingtx
    User-Agent: "Mozilla/5.0 ..."

rate:
  httpx_threads: 50
  httpx_rate_limit: 100
  ffuf_threads: 40
  ffuf_rate_limit: 100
  nuclei_concurrency: 25
  nuclei_rate_limit: 100
  nmap_timing: T4

safety:
  deny_cidrs: [127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
  max_consecutive_errors: 25
```

Every value has a sane default. Nothing is hardcoded in stage logic.

# 🧪 SQL Injection Audit (Stage 8)
Stage 8 is a full payload-injection + response-analysis engine:

1.  **Page discovery** — fetches URLs from stage 4 (`ffuf/<host>.json`), extracts forms, links, and query params

2.  **Baseline capture** — sends the original value first, records status + length + timing

3.  **Payload injection** — per `payloads/sqli_payloads.json` (16 test cases, ~190 payloads), sends each payload

4.  **Response analysis** — matches against:

    -   `payloads/sqli_patterns.py` — ~80 SQL error patterns across MySQL, MariaDB, PostgreSQL, MSSQL, Oracle, SQLite

    -   Stack-trace patterns (Java, PHP, Python, .NET)

    -   Status-code / length differential

    -   Timing differential (for time-based blind payloads)

    -   Pair comparison (for boolean blind payloads — sends TRUE/FALSE pair, confirms only on differential)

5.  **Classification** — maps findings to CWE (CWE-89), CRT category (HackerOne's Common Reporting Taxonomy), confidence (`high`/`medium`/`low`), and severity (`critical`/`high`/`medium`/`low`)

6.  **Early stop** — stops testing a parameter once a `high` confidence hit is confirmed (saves rate budget)

7.  **Safety** — destructive payload filter (`DROP TABLE`, `DELETE FROM`, `EXEC`, `xp_cmdshell`, etc.) is enforced. `allow_destructive` defaults to `false`.

**Output example:**
```
{
  "finding_id": "VSL-SQLI-0001",
  "url": "https://target.example/search?q=hello",
  "parameter": "q",
  "payload": "1' or 1=1 --",
  "payload_case_id": "BBR-SQLi-ENTRY-002",
  "confidence": "high",
  "severity": "high",
  "cwe": "CWE-89",
  "crt_category": "sql_injection",
  "indicators": ["sql_error:mysql", "length_diff:4213->4502"],
  "evidence_snippet": "You have an error in your SQL syntax; check the manual..."
}
```
# 🗺️ Roadmap
Check our Roadmap for our success as we progress along with this design & Build:

## ✅ Built (v1.0)
-   ☑ 8-stage pipeline: scope → httpx → nmap → ffuf → nikto → nuclei → zap → sqli  
-   ☑ Canonical ordering, dependency checking, loud errors  
-   ☑ Live HUD with runic Viking theme  
-   ☑ Per-host artifacts, full provenance, `events.jsonl`  
-   ☑ Safety rails (`deny_cidrs`, circuit breaker, destructive payload filter)  
-   ☑ SQLi audit engine with CWE/CRT/severity classification  

## 🚧 In progress (v1.x)
-   □ **Stage 9 — SSRF** — payload library, canary/callback detection, in-band reflection detection  
-   □ **Stage 10 — XSS** — reflected/stored/DOM, payload library, context-aware detection  
-   □ **Stage 11 — IDOR** — access-control differential testing (paired user sessions, object-ID enumeration)  
-   □ **Stage 12 — RCE** — command injection, template injection, expression-language injection  
-   □ **Stage 13 — Business Logic Flaw** — configurable scenario runner  
-   □ **Stage 14 — BFLA** (Broken Function Level Authorization) — endpoint-level auth matrix  
-   □ **Stage 15 — OAuth Misconfiguration** — flow auditing, redirect URI validation, token leakage  
-   □ ZAP authenticated scanning (form registration + IMAP verification orchestration)  
-   □ Form POST injection in SQLi stage (currently URL params only)  
-   □ JSON body injection (content-type aware)  
-   □ Time-based blind statistical analysis (multi-sample baseline)  
-   □ Report generator (`report.py` — consolidated finding list, sorted by severity, deduped cross-tool)  
-   □ Diff engine (`diff.py` — "what's new since last run?")  
-   □ sqli_payloads.json` v2.1 with `payload_pairs` structure  

## 🔮 Future (v2.0)
-   □**APK Auditing & Mobile Testing** module:

    -   API key extraction (Google, AWS, Firebase, Azure)

    -   Token & endpoint discovery (GraphQL schemas, WebView bridges, deep links)

    -   Secrets / passwords / certificates in binary

    -   URL endpoints & IP addresses from strings/resources

    -   Manifest analysis (exported components, permissions, debuggable flags)

    -   Certificate pinning / root detection bypass checks

-   □ **WebSocket** testing stage
-   □ **GraphQL** introspection + query abuse stage
-   □ **Cloud storage** enumeration (S3 / GCS / Azure Blob)
-   □ **Diff engine + Slack/Discord notifications** for continuous monitoring
-   □ **Docker** packaging (single `docker run` full environment)
-   □ **Plugin architecture** — user-defined stages via Python entry points

# 🧱 Project Structure
```
BB_Run/
├── bb_run.py                          # Orchestrator (CLI + HUD + dispatch)
├── config.yaml                        # All knobs, no magic numbers
├── lib/
│   ├── __init__.py
│   ├── runner.py                      # Subprocess wrapper + safety + logging
│   ├── schema.py                      # Pydantic models (every artifact shape)
│   └── normalize.py                   # Domain/URL canonicalization, dedupe
├── stages/
│   ├── __init__.py
│   ├── stage01_scope.py               # Subfinder / amass / dnsx expansion
│   ├── stage02_httpx.py               # Live host discovery
│   ├── stage03_nmap.py                # Two-tier port & service scan
│   ├── stage04_ffuf.py                # URL inventory (ffuf + katana)
│   ├── stage05_nikto.py               # Nikto web scan
│   ├── stage06_nuclei.py              # Nuclei template scan
│   ├── stage07_zap.py                 # ZAP Automation Framework
│   └── stage08_sqli.py                # SQLi audit engine
├── payloads/
│   ├── __init__.py
│   ├── sqli_payloads.json             # 16 test cases, ~190 payloads
│   └── sqli_patterns.py               # ~80 SQL error signature patterns
├── images/
│   ├── bb_run_banner.jpeg
│   ├── bb_run_pipeline.jpeg
│   └── bb_run_running.jpeg
├── tests/
│   ├── test_normalize.py
│   ├── test_runner.py
│   └── test_schema.py
└── runs/                              # Per-run workspaces (gitignored)
```

# ⚠️ Authorization & Legal
**BB_Run performs active security testing.** It sends real HTTP requests, runs port\
scans, injects payloads, and probes for vulnerabilities.

**Only use BB_Run against:**

-   Systems **you own** (your own domains, VPS, lab, local Docker targets like Juice Shop)

-   Systems for which you have **explicit written authorization** to test

-   Bug bounty programs where the target is **in scope** and the testing conforms to the\
    program's **rules of engagement**

**Never use BB_Run against:**

-   Systems you don't have permission to test

-   Out-of-scope assets, even on programs you're enrolled in

-   Production systems in a way that violates the program's rate limits or testing rules

-   Any target in a jurisdiction where unauthorized testing is illegal

Before every run, verify:

1.  The target is in scope for your program

2.  The program allows automated scanning

3.  Rate limits respect the program's published limits

4.  Any destructive payloads are disabled (`allow_destructive: false`)

5.  You have a working contact channel if you trigger an unintended issue

**If you don't have authorization to test a target, don't run BB_Run against it.**\
That's not a suggestion — it's a legal requirement in nearly every jurisdiction.

# 🤝 Contributing
PRs, issues, and ideas welcome — especially:

-   New stage implementations (SSRF, XSS, IDOR, RCE, BFLA, OAuth, APK)

-   Payload library expansions (must include verification metadata)

-   Platform support (macOS, WSL, non-Kali Debian)

-   Documentation improvements

**Before contributing a payload library:** every test case must include a\
`verification` block (success indicators, confidence weights, severity suggestion)\
so stage 8+ can classify findings automatically. Payloads without verification\
metadata are noise.

---

<div align="center">

### ⚔ Support the Developer ⚔

*If BB_Run helps your authorized workflow, saves you time, or you just appreciate the project, voluntary donations are deeply appreciated.*

[![PayPal](https://img.shields.io/badge/PayPal-Donate%20to%20VSLBeardedVikingTX-00457C?style=for-the-badge&logo=paypal&logoColor=white)](https://paypal.me/VSLBeardedVikingTX)

**☕ [paypal.me/VSLBeardedVikingTX](https://paypal.me/VSLBeardedVikingTX)**

*Donations are strictly voluntary, do not purchase software or commercial rights, and do not constitute proof of purchase. See [LICENSE.md](LICENSE.md).*

</div>

# 📜 License
MIT — see [LICENSE](license.md). Use it responsibly.
<div align="center">

⚔ Built by Bearded Viking · Valhalla Security Labs ⚔

"Skál — and may your findings be plenty"

🌐 Web · 🐙 GitHub · 🏛️ Social
</div>

