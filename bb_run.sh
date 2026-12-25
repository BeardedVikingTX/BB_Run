#!/usr/bin/env bash
###############################################################################
#  bb_run.sh — recon → live-host triage → per-tool scan pipeline
#
#  Designed to live in ~/Desktop/BashScripts/BB_Run/ and be invoked against a
#  domains file that lives anywhere else, e.g.:
#
#      ./bb_run.sh --domains ~/Desktop/HackerOne/<program>/domains.txt
#
#  Pipeline:
#    1) Read the domains file. Lines starting with "*." are wildcard scope ->
#       feeds subdomain enumeration. Plain lines are used as-is.
#    2) Subdomain enum (subfinder + amass, resolved via dnsx) for every
#       wildcard base -> merged + deduped into full_domains_list.txt
#       (written next to the input domains file).
#    3) httpx sweeps full_domains_list.txt for everything it can learn about
#       each host (tech stack, server, TLS, CDN, status, title, hashes...).
#       Only hosts httpx gets a live response from end up in live_domains.txt.
#    4) Every scanner in TOOL ORDER runs against every line of
#       live_domains.txt, one JSON result file per domain per tool, under
#       results/<tool>/<sanitized-domain>.json
#
#  All of this is best-effort: one tool failing on one domain never aborts
#  the run. Check logs/bb_run.log and the per-phase manifest JSON files for
#  what actually happened.
###############################################################################

set -uo pipefail

# ─────────────────────────────────────────────────────────────────────────────
#  CONFIG / DEFAULTS (override via flags)
# ─────────────────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"

DOMAINS_FILE=""
OUT_DIR=""
THREADS=25
HTTP_TIMEOUT=10
TOOL_TIMEOUT=600          # per tool, per domain, hard ceiling (seconds)
SUBENUM_TIMEOUT=300       # per tool, per wildcard base
WORDLIST=""
SKIP_SUBENUM=0
SKIP_SCAN=0
ONLY_TOOLS=""             # comma list, empty = all
NUCLEI_SEVERITY=""        # e.g. "medium,high,critical" — empty = nuclei default

ALL_TOOLS=(nmap nikto whatweb nuclei gau ffuf feroxbuster katana dalfox zap evilspider)

usage() {
    cat <<EOF
Usage: $0 --domains <path/to/domains.txt> [options]

Required:
  --domains PATH        File with one domain/subdomain/wildcard per line.
                         "*.example.com" triggers subdomain enumeration for
                         example.com. Plain lines are used as-is.

Options:
  --out DIR              Output root (default: same directory as --domains)
  --threads N             Concurrency passed to tools that support it (default: $THREADS)
  --wordlist PATH         Wordlist for ffuf/feroxbuster (default: autodetect)
  --tools LIST            Comma list of scanners to run, from:
                           ${ALL_TOOLS[*]}
                          (default: all of them)
  --nuclei-severity LIST  e.g. medium,high,critical (default: nuclei's own default)
  --skip-subenum          Don't run subfinder/amass — use the file as-is
  --skip-scan             Stop after live_domains.txt (recon + triage only)
  -h, --help              This.

Example:
  $0 --domains ~/Desktop/HackerOne/acme/domains.txt --tools nuclei,httpx,nmap
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domains) DOMAINS_FILE="$2"; shift 2 ;;
        --out) OUT_DIR="$2"; shift 2 ;;
        --threads) THREADS="$2"; shift 2 ;;
        --wordlist) WORDLIST="$2"; shift 2 ;;
        --tools) ONLY_TOOLS="$2"; shift 2 ;;
        --nuclei-severity) NUCLEI_SEVERITY="$2"; shift 2 ;;
        --skip-subenum) SKIP_SUBENUM=1; shift ;;
        --skip-scan) SKIP_SCAN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ -z "$DOMAINS_FILE" ]]; then
    echo "ERROR: --domains is required" >&2
    usage
    exit 1
fi
if [[ ! -f "$DOMAINS_FILE" ]]; then
    echo "ERROR: domains file not found: $DOMAINS_FILE" >&2
    exit 1
fi
DOMAINS_FILE="$(cd "$(dirname "$DOMAINS_FILE")" && pwd)/$(basename "$DOMAINS_FILE")"

if [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="$(dirname "$DOMAINS_FILE")"
fi
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

RECON_DIR="$OUT_DIR/recon"
HTTPX_DIR="$OUT_DIR/httpx"
RESULTS_DIR="$OUT_DIR/results"
LOG_DIR="$OUT_DIR/logs"
FULL_LIST="$OUT_DIR/full_domains_list.txt"
LIVE_LIST="$OUT_DIR/live_domains.txt"
LOG_FILE="$LOG_DIR/bb_run.log"

mkdir -p "$RECON_DIR"/{subfinder,amass,dnsx,combined} "$HTTPX_DIR" "$RESULTS_DIR" "$LOG_DIR"
for t in "${ALL_TOOLS[@]}"; do mkdir -p "$RESULTS_DIR/$t"; done

# ─────────────────────────────────────────────────────────────────────────────
#  UI / LOGGING  (kept in the same vein as bb_run_installer.sh)
# ─────────────────────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'
    C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
    C_BLU=$'\033[34m'; C_CYN=$'\033[36m'; C_DIM=$'\033[2m'
else
    C_RESET=""; C_BOLD=""; C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_CYN=""; C_DIM=""
fi

ts() { date '+%Y-%m-%d %H:%M:%S'; }
log()  { echo "[$(ts)] $*" >> "$LOG_FILE"; }
ok()   { printf "  ${C_GRN}${C_BOLD}✓${C_RESET} %s\n" "$*"; log "OK: $*"; }
warn() { printf "  ${C_YEL}${C_BOLD}!${C_RESET} %s\n" "$*"; log "WARN: $*"; }
fail() { printf "  ${C_RED}${C_BOLD}✗${C_RESET} %s\n" "$*"; log "FAIL: $*"; }
info() { printf "  ${C_DIM}•${C_RESET} %s\n" "$*"; log "INFO: $*"; }
section() { printf "\n${C_CYN}${C_BOLD}── %s ──${C_RESET}\n" "$1"; log "=== $1 ==="; }

have() { command -v "$1" >/dev/null 2>&1; }

# ─────────────────────────────────────────────────────────────────────────────
#  SMALL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

# Turn any URL/host/wildcard-stripped string into a filesystem-safe name.
sanitize_name() {
    echo "$1" | sed -E 's#^[a-zA-Z]+://##; s#[:/\\?&=%*]+#_#g; s#_+$##'
}

# Strip scheme + path/port down to a bare hostname, for tools (nmap) that
# want a host, not a URL.
host_only() {
    echo "$1" | sed -E 's#^[a-zA-Z]+://##; s#[:/].*$##'
}

# Run a command with a hard timeout; never let the whole pipeline die because
# one tool hung or wasn't installed. Logs stdout/stderr to $LOG_FILE on failure.
run_step() {
    local timeout_s="$1" desc="$2"; shift 2
    local out
    if ! have "$1"; then
        warn "$desc — '$1' not found in PATH, skipping"
        return 127
    fi
    log "RUN ($timeout_s s): $*"
    if out="$(timeout "$timeout_s" "$@" 2>&1)"; then
        return 0
    else
        local rc=$?
        {
            echo "---- $desc failed (rc=$rc) ----"
            echo "$out"
            echo "---- end output ----"
        } >> "$LOG_FILE"
        return "$rc"
    fi
}

# Wrap a newline-delimited text file into a JSON array (for tools like gau
# that don't speak JSON natively).
lines_to_json_array() {
    local in="$1" out="$2"
    if have jq; then
        jq -R -s 'split("\n") | map(select(length > 0))' "$in" > "$out" 2>/dev/null || echo "[]" > "$out"
    else
        # crude fallback if jq is somehow missing
        {
            echo "["
            sed -e 's/\\/\\\\/g; s/"/\\"/g; s/^/"/; s/$/",/' "$in" | sed '$ s/,$//'
            echo "]"
        } > "$out"
    fi
}

tool_wanted() {
    local t="$1"
    [[ -z "$ONLY_TOOLS" ]] && return 0
    [[ ",$ONLY_TOOLS," == *",$t,"* ]]
}

# ─────────────────────────────────────────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────────────────────────────────────────
section "BB_RUN"
info "Domains file : $DOMAINS_FILE"
info "Output root  : $OUT_DIR"
info "Threads      : $THREADS"
info "Log file     : $LOG_FILE"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 0 — PARSE THE INPUT DOMAINS FILE
# ─────────────────────────────────────────────────────────────────────────────
section "PHASE 0 · PARSING DOMAINS FILE"

declare -A SEEN_EXACT=()
declare -A SEEN_WILDCARD=()
EXACT_DOMAINS=()
WILDCARD_BASES=()

while IFS= read -r raw || [[ -n "$raw" ]]; do
    line="$(echo "$raw" | tr -d '\r' | xargs)"   # trim CR + whitespace
    [[ -z "$line" ]] && continue
    [[ "$line" == \#* ]] && continue
    if [[ "$line" == \*.* ]]; then
        base="${line#\*.}"
        if [[ -z "${SEEN_WILDCARD[$base]+x}" ]]; then
            SEEN_WILDCARD["$base"]=1
            WILDCARD_BASES+=("$base")
        fi
        # the apex itself is always in scope too
        if [[ -z "${SEEN_EXACT[$base]+x}" ]]; then
            SEEN_EXACT["$base"]=1
            EXACT_DOMAINS+=("$base")
        fi
    else
        if [[ -z "${SEEN_EXACT[$line]+x}" ]]; then
            SEEN_EXACT["$line"]=1
            EXACT_DOMAINS+=("$line")
        fi
    fi
done < "$DOMAINS_FILE"

ok "${#EXACT_DOMAINS[@]} explicit domain(s), ${#WILDCARD_BASES[@]} wildcard base(s) requiring enumeration"
(( ${#WILDCARD_BASES[@]} > 0 )) && info "Wildcard bases: ${WILDCARD_BASES[*]}"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 1 — SUBDOMAIN ENUMERATION (only for wildcard bases)
# ─────────────────────────────────────────────────────────────────────────────
if (( SKIP_SUBENUM )) || (( ${#WILDCARD_BASES[@]} == 0 )); then
    (( SKIP_SUBENUM )) && info "Subdomain enumeration skipped (--skip-subenum)"
    (( ${#WILDCARD_BASES[@]} == 0 )) && info "No '*.' entries in the domains file — nothing to enumerate"
else
    section "PHASE 1 · SUBDOMAIN ENUMERATION"
    for base in "${WILDCARD_BASES[@]}"; do
        info "enumerating: $base"
        sf_out="$RECON_DIR/subfinder/${base}.txt"
        am_out="$RECON_DIR/amass/${base}.txt"
        combined="$RECON_DIR/combined/${base}.txt"

        run_step "$SUBENUM_TIMEOUT" "subfinder($base)" \
            subfinder -d "$base" -silent -all -o "$sf_out" \
            && ok "subfinder done → $(wc -l < "$sf_out" 2>/dev/null || echo 0) hosts" \
            || warn "subfinder produced nothing for $base"

        run_step "$SUBENUM_TIMEOUT" "amass($base)" \
            amass enum -passive -norecursive -d "$base" -o "$am_out" \
            && ok "amass done → $(wc -l < "$am_out" 2>/dev/null || echo 0) hosts" \
            || warn "amass produced nothing for $base"

        cat "$sf_out" "$am_out" 2>/dev/null | sed '/^$/d' | sort -u > "$combined"

        # Resolve what we found so full_domains_list.txt isn't full of dead names.
        resolved="$RECON_DIR/dnsx/${base}.txt"
        if have dnsx && [[ -s "$combined" ]]; then
            run_step "$SUBENUM_TIMEOUT" "dnsx($base)" \
                dnsx -silent -l "$combined" -o "$resolved" \
                && ok "dnsx resolved $(wc -l < "$resolved" 2>/dev/null || echo 0)/$(wc -l < "$combined") candidates" \
                || { warn "dnsx failed for $base — keeping unresolved candidate list"; cp "$combined" "$resolved"; }
        else
            cp "$combined" "$resolved" 2>/dev/null || touch "$resolved"
        fi

        while IFS= read -r sub; do
            [[ -z "$sub" ]] && continue
            if [[ -z "${SEEN_EXACT[$sub]+x}" ]]; then
                SEEN_EXACT["$sub"]=1
                EXACT_DOMAINS+=("$sub")
            fi
        done < "$resolved"
    done
fi

# ─────────────────────────────────────────────────────────────────────────────
#  BUILD full_domains_list.txt
# ─────────────────────────────────────────────────────────────────────────────
section "BUILDING full_domains_list.txt"
printf '%s\n' "${EXACT_DOMAINS[@]}" | sed '/^$/d' | sort -u > "$FULL_LIST"
ok "full_domains_list.txt → $(wc -l < "$FULL_LIST") unique host(s) → $FULL_LIST"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 2 — HTTPX: learn everything about every candidate, keep only live ones
# ─────────────────────────────────────────────────────────────────────────────
section "PHASE 2 · HTTPX LIVE-HOST ENRICHMENT"
HTTPX_RAW="$HTTPX_DIR/httpx_raw.jsonl"

if ! have httpx; then
    fail "httpx not found in PATH — cannot determine live hosts, aborting scan phase"
    cp "$FULL_LIST" "$LIVE_LIST"
    warn "falling back to treating every entry in full_domains_list.txt as 'live' (unverified)"
else
    # -json: one JSON object per line, only for hosts httpx got a response from.
    # Flags below pull as much metadata as a stock httpx build supports; if your
    # version errors on any single flag, drop it — run `httpx -h` to check names.
    run_step "$((HTTP_TIMEOUT * 2 + 120))" "httpx sweep" \
        httpx -l "$FULL_LIST" \
            -silent -json -o "$HTTPX_RAW" \
            -status-code -title -tech-detect -web-server -content-length \
            -location -cname -ip -asn -cdn -favicon -jarm -hash sha256 \
            -method -websocket -tls-probe -vhost -follow-redirects \
            -threads "$THREADS" -timeout "$HTTP_TIMEOUT" -retries 1 \
        && ok "httpx sweep complete" \
        || warn "httpx exited non-zero — check $LOG_FILE (partial results may still be usable)"

    if [[ -s "$HTTPX_RAW" ]] && have jq; then
        jq -r '.url' "$HTTPX_RAW" 2>/dev/null | sed '/^$/d' | sort -u > "$LIVE_LIST"
    elif [[ -s "$HTTPX_RAW" ]]; then
        grep -oE '"url":"[^"]*"' "$HTTPX_RAW" | sed -E 's/"url":"(.*)"/\1/' | sort -u > "$LIVE_LIST"
    else
        touch "$LIVE_LIST"
    fi
    ok "live_domains.txt → $(wc -l < "$LIVE_LIST" 2>/dev/null || echo 0) live host(s) → $LIVE_LIST"
fi

if (( SKIP_SCAN )); then
    section "DONE (--skip-scan)"
    info "Recon + triage complete. Scan phase skipped by request."
    exit 0
fi

if [[ ! -s "$LIVE_LIST" ]]; then
    fail "live_domains.txt is empty — nothing to scan. Stopping here."
    exit 1
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 3 — PER-TOOL SCANS AGAINST EVERY LIVE DOMAIN
#  One JSON result file per domain per tool: results/<tool>/<safe-name>.json
# ─────────────────────────────────────────────────────────────────────────────
section "PHASE 3 · SCANNING LIVE HOSTS"

mapfile -t LIVE_HOSTS < "$LIVE_LIST"
TOTAL=${#LIVE_HOSTS[@]}
info "scanning $TOTAL live host(s) with: ${ALL_TOOLS[*]}"
[[ -n "$ONLY_TOOLS" ]] && info "restricted to --tools: $ONLY_TOOLS"

scan_nmap() {
    local url="$1" safe="$2"
    local host; host="$(host_only "$url")"
    local xml="$RESULTS_DIR/nmap/${safe}.xml"
    local json="$RESULTS_DIR/nmap/${safe}.json"
    if run_step "$TOOL_TIMEOUT" "nmap($host)" \
        nmap -sV -Pn -T4 --top-ports 1000 -oX "$xml" "$host"; then
        python3 "$SCRIPT_DIR/lib/nmap_xml_to_json.py" "$xml" "$json" 2>/dev/null \
            || echo '{"error":"xml_to_json_conversion_failed"}' > "$json"
        ok "nmap → $json"
    else
        fail "nmap failed on $host"
    fi
}

scan_nikto() {
    local url="$1" safe="$2"
    local json="$RESULTS_DIR/nikto/${safe}.json"
    if run_step "$TOOL_TIMEOUT" "nikto($url)" \
        nikto -h "$url" -Format json -output "$json"; then
        ok "nikto → $json"
    else
        fail "nikto failed on $url"
    fi
}

scan_whatweb() {
    local url="$1" safe="$2"
    local json="$RESULTS_DIR/whatweb/${safe}.json"
    if run_step "$TOOL_TIMEOUT" "whatweb($url)" \
        whatweb -a 3 --log-json="$json" "$url"; then
        ok "whatweb → $json"
    else
        fail "whatweb failed on $url"
    fi
}

scan_nuclei() {
    local url="$1" safe="$2"
    local json="$RESULTS_DIR/nuclei/${safe}.json"
    local sev_args=()
    [[ -n "$NUCLEI_SEVERITY" ]] && sev_args=(-severity "$NUCLEI_SEVERITY")
    if run_step "$TOOL_TIMEOUT" "nuclei($url)" \
        nuclei -u "$url" -jsonl -o "$json" -silent "${sev_args[@]}"; then
        [[ -f "$json" ]] || echo "" > "$json"
        ok "nuclei → $json"
    else
        fail "nuclei failed on $url"
    fi
}

scan_gau() {
    local url="$1" safe="$2"
    local host; host="$(host_only "$url")"
    local raw="$RESULTS_DIR/gau/${safe}.txt"
    local json="$RESULTS_DIR/gau/${safe}.json"
    if run_step "$TOOL_TIMEOUT" "gau($host)" \
        bash -c "gau '$host' > '$raw'"; then
        lines_to_json_array "$raw" "$json"
        ok "gau → $json"
    else
        fail "gau failed on $host"
    fi
}

scan_ffuf() {
    local url="$1" safe="$2"
    if [[ -z "$WORDLIST" ]]; then
        warn "ffuf($url) skipped — no wordlist available (pass --wordlist)"
        return
    fi
    local json="$RESULTS_DIR/ffuf/${safe}.json"
    local target="${url%/}/FUZZ"
    if run_step "$TOOL_TIMEOUT" "ffuf($url)" \
        ffuf -u "$target" -w "$WORDLIST" -of json -o "$json" \
             -t "$THREADS" -mc 200,204,301,302,307,401,403 -s; then
        ok "ffuf → $json"
    else
        fail "ffuf failed on $url"
    fi
}

scan_feroxbuster() {
    local url="$1" safe="$2"
    if [[ -z "$WORDLIST" ]]; then
        warn "feroxbuster($url) skipped — no wordlist available (pass --wordlist)"
        return
    fi
    local json="$RESULTS_DIR/feroxbuster/${safe}.json"
    if run_step "$TOOL_TIMEOUT" "feroxbuster($url)" \
        feroxbuster -u "$url" -w "$WORDLIST" --json -q -k -o "$json"; then
        ok "feroxbuster → $json"
    else
        fail "feroxbuster failed on $url"
    fi
}

scan_katana() {
    local url="$1" safe="$2"
    local json="$RESULTS_DIR/katana/${safe}.json"
    if run_step "$TOOL_TIMEOUT" "katana($url)" \
        katana -u "$url" -jsonl -o "$json" -silent; then
        [[ -f "$json" ]] || echo "" > "$json"
        ok "katana → $json"
    else
        fail "katana failed on $url"
    fi
}

scan_dalfox() {
    local url="$1" safe="$2"
    local json="$RESULTS_DIR/dalfox/${safe}.json"
    if run_step "$TOOL_TIMEOUT" "dalfox($url)" \
        dalfox url "$url" --format json -o "$json" --silence; then
        ok "dalfox → $json"
    else
        fail "dalfox failed on $url"
    fi
}

scan_zap() {
    local url="$1" safe="$2"
    local json="$RESULTS_DIR/zap/${safe}.json"
    if ! have zap.sh && ! have zap-baseline.py; then
        warn "zap($url) skipped — zap.sh / zap-baseline.py not found in PATH"
        return
    fi
    if have zap.sh; then
        # Quick-scan mode: spins up ZAP headless, spiders + actively scans, writes report.
        if run_step "$((TOOL_TIMEOUT * 2))" "zap($url)" \
            zap.sh -cmd -quickurl "$url" -quickout "$json" -quickprogress; then
            ok "zap → $json"
        else
            fail "zap failed on $url"
        fi
    else
        # Docker-style baseline script fallback, if that's what's on PATH instead.
        if run_step "$((TOOL_TIMEOUT * 2))" "zap-baseline($url)" \
            zap-baseline.py -t "$url" -J "$json"; then
            ok "zap-baseline → $json"
        else
            fail "zap-baseline failed on $url"
        fi
    fi
}

# Placeholder for the unconfirmed "EvilSpider" entry from your tool list.
# Wire in the real binary/flags here once you confirm what it maps to —
# everything else (dispatch, timeout wrapper, logging, manifest) already
# treats it like any other scanner.
scan_evilspider() {
    local url="$1" safe="$2"
    warn "evilspider($url) skipped — tool not yet identified/configured (see scan_evilspider() in bb_run.sh)"
}

cur=0
for url in "${LIVE_HOSTS[@]}"; do
    [[ -z "$url" ]] && continue
    (( cur++ ))
    safe="$(sanitize_name "$url")"
    printf "\n${C_BLU}${C_BOLD}[$cur/$TOTAL]${C_RESET} %s\n" "$url"

    for tool in "${ALL_TOOLS[@]}"; do
        tool_wanted "$tool" || continue
        case "$tool" in
            nmap)         scan_nmap        "$url" "$safe" ;;
            nikto)        scan_nikto       "$url" "$safe" ;;
            whatweb)      scan_whatweb     "$url" "$safe" ;;
            nuclei)       scan_nuclei      "$url" "$safe" ;;
            gau)          scan_gau         "$url" "$safe" ;;
            ffuf)         scan_ffuf        "$url" "$safe" ;;
            feroxbuster)  scan_feroxbuster "$url" "$safe" ;;
            katana)       scan_katana      "$url" "$safe" ;;
            dalfox)       scan_dalfox      "$url" "$safe" ;;
            zap)          scan_zap         "$url" "$safe" ;;
            evilspider)   scan_evilspider  "$url" "$safe" ;;
        esac
    done
done

# ─────────────────────────────────────────────────────────────────────────────
#  SUMMARY MANIFEST
# ─────────────────────────────────────────────────────────────────────────────
section "SUMMARY"
MANIFEST="$OUT_DIR/bb_run_manifest.json"
{
    echo "{"
    echo "  \"generated_at\": \"$(ts)\","
    echo "  \"domains_file\": \"$DOMAINS_FILE\","
    echo "  \"full_domains_count\": $(wc -l < "$FULL_LIST" 2>/dev/null || echo 0),"
    echo "  \"live_domains_count\": $(wc -l < "$LIVE_LIST" 2>/dev/null || echo 0),"
    echo "  \"results_dir\": \"$RESULTS_DIR\""
    echo "}"
} > "$MANIFEST"

ok "full_domains_list.txt : $FULL_LIST"
ok "live_domains.txt      : $LIVE_LIST"
ok "per-tool JSON results : $RESULTS_DIR/<tool>/<domain>.json"
ok "manifest               : $MANIFEST"
ok "log                     : $LOG_FILE"
