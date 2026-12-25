# bb_run — recon → triage → scan pipeline

## Install

```
mkdir -p ~/Desktop/BashScripts/BB_Run
cp bb_run.sh ~/Desktop/BashScripts/BB_Run/
cp -r lib ~/Desktop/BashScripts/BB_Run/
chmod +x ~/Desktop/BashScripts/BB_Run/bb_run.sh
```

`lib/nmap_xml_to_json.py` must sit next to `bb_run.sh` in a `lib/` folder —
the script resolves it relative to its own location, so it doesn't matter
where you invoke it from.

## Run

```
~/Desktop/BashScripts/BB_Run/bb_run.sh --domains ~/Desktop/HackerOne/<program>/domains.txt
```

Everything the script writes (`full_domains_list.txt`, `live_domains.txt`,
`recon/`, `httpx/`, `results/`, `logs/`) lands next to the `domains.txt` you
pointed it at, not in the script's own folder — use `--out DIR` to redirect
that.

## Domains file format

```
example.com          # scanned as-is
*.example.com         # triggers subfinder + amass + dnsx subdomain enum
sub.example.com       # scanned as-is, no enumeration
```

## What it does, in order

1. **Parse** — splits the file into exact entries and `*.`-wildcard bases.
2. **Enumerate** (wildcards only) — `subfinder` + `amass -passive`, merged and
   resolved through `dnsx` so dead candidates don't make it further.
3. **`full_domains_list.txt`** — every exact entry + every resolved
   subdomain, deduped.
4. **`httpx`** sweeps that list with a wide flag set (status, title, tech
   stack, server, TLS, CDN, ASN, favicon hash, JARM, etc.) and writes
   `httpx/httpx_raw.jsonl`. Only hosts it got a live response from are
   written out to **`live_domains.txt`**.
5. **Scan** — every live host goes through each enabled scanner, one JSON
   file per tool per host: `results/<tool>/<sanitized-host>.json`.

One tool failing or hanging on one host never stops the run — it's logged
to `logs/bb_run.log` and the loop moves on. `--tool-timeout` enforcement is
built in (`TOOL_TIMEOUT` in the script, default 600s/host/tool).

## Flags

```
--out DIR               output root (default: domains file's own directory)
--threads N              concurrency for tools that support it (default 25)
--wordlist PATH          required for ffuf/feroxbuster — no autodetect bundled;
                         point it at e.g. /usr/share/seclists/Discovery/Web-Content/common.txt
--tools a,b,c            restrict to a subset, from:
                         nmap nikto whatweb nuclei gau ffuf feroxbuster katana dalfox zap evilspider
--nuclei-severity LIST   e.g. medium,high,critical
--skip-subenum           use the domains file as-is, don't run subfinder/amass
--skip-scan              stop after live_domains.txt — recon/triage only
```

## Naming decisions I made for you to confirm

Your tool list included a couple of names that don't map 1:1 onto a
standard binary:

- **"Aner"** → treated as **`anew`**. It's a dedup/filter utility, not a
  scanner, so it's used internally (deduping subdomain lists) rather than
  run as its own per-domain step. If you meant something else, say so.
- **"OWASP ZP"** → **OWASP ZAP**, run via `zap.sh -cmd -quickurl ... -quickout`
  (falls back to `zap-baseline.py -J` if that's what's on your PATH instead).
  ZAP's quick-scan mode is the roughest edge of this whole pipeline — it's
  slow, and JSON report support depends on your ZAP version. Worth a manual
  test run against one host before trusting it in the main loop.
- **"EvilSpider"** — not a tool I recognize in the standard recon stack, so
  I didn't guess. There's a `scan_evilspider()` stub wired into the
  dispatcher (same timeout/logging/JSON-path conventions as everything
  else) — tell me what binary and flags it actually needs and I'll fill it
  in for real.

## Known rough edges worth testing against one real target first

- **httpx flags**: the flag set I used is broad and matches recent httpx
  versions, but ProjectDiscovery renames/removes flags between releases.
  Run `httpx -h` and diff against the flags in `bb_run.sh` if the sweep
  errors out.
- **nmap → JSON**: nmap has no native JSON output, so `lib/nmap_xml_to_json.py`
  parses its `-oX` XML into JSON (ports, service/version, OS guesses). It's
  a small stdlib-only converter, not a full nmap XML schema implementation —
  extend it if you need fields it doesn't currently pull out (NSE script
  output is captured; per-host `trace`/`times` blocks aren't).
- **ffuf / feroxbuster** need a wordlist you provide — there's no bundled
  default, so pass `--wordlist`.
