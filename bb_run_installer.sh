#!/usr/bin/env bash
###############################################################################
#  ⚔  VALHALLA TOOLSMITH v5.0  ⚔
#  "Hversu hart sem þú berð höggin, það er ekki það sem skiptir máli."
#
#  Checks whether each tool is already installed (and where); installs only
#  what's missing, skips the rest. Safe to re-run — a failed tool from last
#  time is simply retried, everything already present is left alone.
#
#  v5.0 changes (fixes real bugs found in a live run, not cosmetic):
#   - GOPROXY fallback was comma-separated, which only advances to the next
#     mirror on a clean 404 — NOT on a timeout/hang. That's exactly what was
#     happening: every go-based tool burned 2×GO_TIMEOUT doing nothing, then
#     failed, because the configured proxy never properly fails over. Fixed
#     by building a pipe-separated chain, which advances on ANY error.
#   - Every installer was redirecting stderr to /dev/null, so failures (e.g.
#     theharvester) gave zero diagnostic info. Now the real error output is
#     captured and the last lines are written to the log on failure.
#   - apt installs ran `apt-get update` before EVERY single package. Now it's
#     once per run, and pending apt packages install in one batch call (with
#     automatic fallback to one-by-one if a single bad package name would
#     otherwise block the whole batch).
#   - go/pip/zap/reconftw installs (the slow, network-bound ones) now run
#     with bounded parallelism (--jobs, default 4) instead of strictly
#     sequentially — this is what was making full runs take 40+ minutes.
###############################################################################

set -uo pipefail

# ─────────────────────────────────────────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────────────────────────────────────────
VERSION="5.0.0"
JSON_OUT="${JSON_OUT:-$PWD/bb_run_installation_paths.json}"
LOG_FILE="${LOG_FILE:-$PWD/bb_valhalla_install.log}"
export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"

APT_TIMEOUT=180
GO_TIMEOUT=240
PIP_TIMEOUT=150
ZAP_TIMEOUT=600
RECONFTW_TIMEOUT=600
JOBS=4

while [[ $# -gt 0 ]]; do
    case "$1" in
        --jobs) JOBS="$2"; shift 2 ;;
        --apt-timeout) APT_TIMEOUT="$2"; shift 2 ;;
        --go-timeout) GO_TIMEOUT="$2"; shift 2 ;;
        --pip-timeout) PIP_TIMEOUT="$2"; shift 2 ;;
        -h|--help)
            cat <<EOF
Usage: $0 [--jobs N] [--apt-timeout S] [--go-timeout S] [--pip-timeout S]
  --jobs N          parallel go/pip/zap/reconftw installs (default: $JOBS)
  --apt-timeout S   seconds before an apt step is killed (default: $APT_TIMEOUT)
  --go-timeout S    seconds before a go install is killed (default: $GO_TIMEOUT)
  --pip-timeout S   seconds before a pip install is killed (default: $PIP_TIMEOUT)
EOF
            exit 0 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

if [[ -t 1 ]] && command -v tput >/dev/null 2>&1; then
    COLS="$(tput cols 2>/dev/null || echo 80)"
    HAS_COLOR=1
else
    COLS="${COLUMNS:-80}"
    HAS_COLOR=0
fi
(( COLS < 60 )) && COLS=60

# ─────────────────────────────────────────────────────────────────────────────
#  COLOR / STYLE
# ─────────────────────────────────────────────────────────────────────────────
if (( HAS_COLOR )); then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
    C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
    C_BLU=$'\033[34m'; C_MAG=$'\033[35m'; C_CYN=$'\033[36m'
    C_WHT=$'\033[37m'; C_ORANGE=$'\033[38;5;208m'
else
    C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GRN=""; C_YEL=""
    C_BLU=""; C_MAG=""; C_CYN=""; C_WHT=""; C_ORANGE=""
fi

# ─────────────────────────────────────────────────────────────────────────────
#  LOGGING
# ─────────────────────────────────────────────────────────────────────────────
ts() { date '+%Y-%m-%d %H:%M:%S'; }
log()  { echo "[$(ts)] $*" >> "$LOG_FILE"; }
ok()   { printf "  ${C_GRN}${C_BOLD}✓${C_RESET} %s\n" "$*"; log "OK: $*"; }
skip() { printf "  ${C_CYN}${C_BOLD}↺${C_RESET} %s\n" "$*"; log "SKIP: $*"; }
fail() { printf "  ${C_RED}${C_BOLD}✗${C_RESET} %s\n" "$*"; log "FAIL: $*"; }
info() { printf "  ${C_DIM}•${C_RESET} %s\n" "$*"; log "INFO: $*"; }

# Log the real error output of a failed step (truncated) so failures are
# diagnosable from the log file instead of just saying "it failed".
log_failure_detail() {
    local label="$1" output="$2"
    {
        echo "---- $label failed — last 40 lines of output ----"
        echo "$output" | tail -40
        echo "---- end ----"
    } >> "$LOG_FILE"
}

# ─────────────────────────────────────────────────────────────────────────────
#  ASCII ART
# ─────────────────────────────────────────────────────────────────────────────
banner_full() {
cat <<'EOF'
       ╔══════════════════════════════════════════════════════════════════╗
       ║                                                                  ║
       ║        ██╗   ██╗ █████╗ ██╗     ██╗  ██╗ █████╗ ██╗     ██╗      ║
       ║        ██║   ██║██╔══██╗██║     ██║  ██║██╔══██╗██║     ██║      ║
       ║        ██║   ██║███████║██║     ███████║███████║██║     ██║      ║
       ║        ╚██╗ ██╔╝██╔══██║██║     ██╔══██║██╔══██║██║     ██║      ║
       ║         ╚████╔╝ ██║  ██║███████╗██║  ██║██║  ██║███████╗███████╗ ║
       ║          ╚═══╝  ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝ ║
       ║                                                                  ║
       ║         ⚔  T O O L S M I T H   v 5 . 0   ·   A R S E N A L  ⚔    ║
       ║        "Það er ekki hamarinn sem telur — heldur höggið."         ║
       ║                                                                  ║
       ╚══════════════════════════════════════════════════════════════════╝
EOF
}
banner_compact() {
cat <<'EOF'
  ╔═══════════════════════════════════════════════════╗
  ║   ⚔  VALHALLA TOOLSMITH v5.0  ·  ARSENAL  ⚔      ║
  ╚═══════════════════════════════════════════════════╝
EOF
}
banner() { if (( COLS >= 78 )); then banner_full; else banner_compact; fi; }

# ─────────────────────────────────────────────────────────────────────────────
#  HUD HELPERS
# ─────────────────────────────────────────────────────────────────────────────
hr() {
    local ch="${1:-─}" n=$(( COLS - 4 ))
    local line; printf -v line '%*s' "$n" ''; line="${line// /$ch}"
    printf "${C_DIM}  %s${C_RESET}\n" "$line"
}

section() {
    echo
    printf "${C_CYN}${C_BOLD}  ┌─[ %s ]" "$1"
    local n=$(( COLS - 14 - ${#1} )); (( n < 0 )) && n=0
    local fill; printf -v fill '%*s' "$n" ''; fill="${fill// /─}"
    printf "%s┐${C_RESET}\n" "$fill"
    hr "─"
}

kv() { printf "  ${C_DIM}%-18s${C_RESET} ${C_BOLD}%s${C_RESET}\n" "$1" "$2"; }

# ─────────────────────────────────────────────────────────────────────────────
#  DYNAMIC TOOL REGISTRY
#  Format: "bin|installer|package_or_module|category"
#  installer: apt | go | pip | zap | reconftw | skip
# ─────────────────────────────────────────────────────────────────────────────
TOOLS=(
    # ── Core system / network ──────────────────────────────────────────
    "nmap|apt|nmap|Network"
    "jq|apt|jq|Utility"
    "curl|apt|curl|Utility"
    "git|apt|git|Utility"
    "python3|apt|python3|Utility"
    "pip3|apt|python3-pip|Utility"
    # ── Web scanners (apt) ────────────────────────────────────────────
    "nikto|apt|nikto|Web"
    "whatweb|apt|whatweb|Web"
    "ffuf|apt|ffuf|Fuzzing"
    "feroxbuster|apt|feroxbuster|Fuzzing"
    "sqlmap|apt|sqlmap|Injection"
    "amass|apt|amass|Recon"
    "theharvester|apt|python3-theharvester|OSINT"
    "dnsrecon|apt|dnsrecon|Recon"
    "wfuzz|apt|wfuzz|Fuzzing"
    # ── ProjectDiscovery (Go, latest) ─────────────────────────────────
    "subfinder|go|github.com/projectdiscovery/subfinder/v2/cmd/subfinder|Recon"
    "httpx|go|github.com/projectdiscovery/httpx/cmd/httpx|Recon"
    "dnsx|go|github.com/projectdiscovery/dnsx/cmd/dnsx|Recon"
    "nuclei|go|github.com/projectdiscovery/nuclei/v3/cmd/nuclei|Scanner"
    "katana|go|github.com/projectdiscovery/katana/cmd/katana|Crawler"
    "naabu|go|github.com/projectdiscovery/naabu/v2/cmd/naabu|Network"
    "tlsx|go|github.com/projectdiscovery/tlsx/cmd/tlsx|Enrich"
    "cdncheck|go|github.com/projectdiscovery/cdncheck/cmd/cdncheck|Enrich"
    "asnmap|go|github.com/projectdiscovery/asnmap/cmd/asnmap|Recon"
    "mapcidr|go|github.com/projectdiscovery/mapcidr/cmd/mapcidr|Utility"
    "uncover|go|github.com/projectdiscovery/uncover/cmd/uncover|OSINT"
    "chaos|go|github.com/projectdiscovery/chaos-client/cmd/chaos|Recon"
    "interactsh|go|github.com/projectdiscovery/interactsh/cmd/interactsh-client|OOB"
    "notify|go|github.com/projectdiscovery/notify/cmd/notify|Utility"
    "alterx|go|github.com/projectdiscovery/alterx/cmd/alterx|Recon"
    "shuffledns|go|github.com/projectdiscovery/shuffledns/cmd/shuffledns|Recon"
    # ── Community Go tools ────────────────────────────────────────────
    "dalfox|go|github.com/hahwul/dalfox/v2|Injection"
    "anew|go|github.com/tomnomnom/anew|Utility"
    "gau|go|github.com/lc/gau/v2/cmd/gau|Recon"
    "assetfinder|go|github.com/tomnomnom/assetfinder|Recon"
    "waybackurls|go|github.com/tomnomnom/waybackurls|Recon"
    "qsreplace|go|github.com/tomnomnom/qsreplace|Utility"
    "findomain|go|github.com/Findomain/Findomain|Recon"
    "puredns|go|github.com/d3mondev/puredns/v2|Recon"
    "gotator|go|github.com/Josue87/gotator|Recon"
    "github-subdomains|go|github.com/gwen001/github-subdomains|OSINT"
    "unfurl|go|github.com/tomnomnom/unfurl|Utility"
    "hakrawler|go|github.com/hakluke/hakrawler|Crawler"
    "gospider|go|github.com/jaeles-project/gospider|Crawler"
    # ── Python tools (pip) ────────────────────────────────────────────
    "leakkill|pip|leakkill|Secrets"
    # ── Heavy / manual ────────────────────────────────────────────────
    "zaproxy|zap|zaproxy|Web"
    "reconftw|reconftw|reconftw|Suite"
)

# ─────────────────────────────────────────────────────────────────────────────
#  PATH RESOLUTION
# ─────────────────────────────────────────────────────────────────────────────
resolve_path() {
    local bin="$1" p
    for p in "$HOME/go/bin/$bin" "$HOME/.local/bin/$bin" \
             "/usr/local/bin/$bin" "/usr/bin/$bin" "/bin/$bin"; do
        if [[ -x "$p" ]]; then echo "$p"; return 0; fi
    done
    command -v "$bin" 2>/dev/null || return 1
}

get_version() {
    local path="$1" v=""
    case "$(basename "$path")" in
        nuclei)    v=$("$path" -version 2>/dev/null | head -1) ;;
        httpx)     v=$("$path" -version 2>/dev/null | head -1) ;;
        subfinder) v=$("$path" -version 2>/dev/null | head -1) ;;
        dnsx)      v=$("$path" -version 2>/dev/null | head -1) ;;
        katana)    v=$("$path" -version 2>/dev/null | head -1) ;;
        naabu)     v=$("$path" -version 2>/dev/null | head -1) ;;
        tlsx)      v=$("$path" -version 2>/dev/null | head -1) ;;
        nmap)      v=$("$path" --version 2>/dev/null | head -1) ;;
        ffuf)      v=$("$path" -V 2>/dev/null | head -1) ;;
        sqlmap)    v=$("$path" --version 2>/dev/null | head -1) ;;
        nikto)     v=$("$path" -Version 2>/dev/null | grep -i version | head -1) ;;
        jq)        v=$("$path" --version 2>/dev/null | head -1) ;;
        *)         v=$("$path" --version 2>/dev/null | head -1) ;;
    esac
    v="${v//\"/}"; v="${v//$'\n'/ }"; v="${v:0:80}"
    echo "$v"
}

# ─────────────────────────────────────────────────────────────────────────────
#  GO PROXY CHAIN — the actual bug fix.
#  Builds a PIPE-separated chain (not comma). Go's module resolution only
#  advances to the next entry on EVERY entry separator type when the current
#  one errors — but critically, "," only advances on a clean 404/410, while
#  "|" advances on ANY error, including the timeouts/hangs that were killing
#  every go-based tool in the old script. We preserve whatever the user has
#  configured first (so a working regional mirror like goproxy.cn is still
#  tried first), then chain known-good public mirrors, then "direct" last.
# ─────────────────────────────────────────────────────────────────────────────
build_goproxy_chain() {
    local current chain=()
    current="$(go env GOPROXY 2>/dev/null || true)"

    add() {
        local x="$1"
        [[ -z "$x" || "$x" == "off" ]] && return
        local e
        for e in "${chain[@]}"; do [[ "$e" == "$x" ]] && return; done
        chain+=("$x")
    }

    local part
    IFS=',|' read -ra parts <<< "$current"
    for part in "${parts[@]:-}"; do add "$part"; done

    add "https://goproxy.cn"
    add "https://proxy.golang.org"
    add "https://goproxy.io"
    add "direct"

    local IFS='|'
    echo "${chain[*]}"
}

# ─────────────────────────────────────────────────────────────────────────────
#  INSTALLERS — each captures real output now instead of discarding it.
# ─────────────────────────────────────────────────────────────────────────────
install_apt_one() {
    local pkg="$1" out
    dpkg -s "$pkg" &>/dev/null 2>&1 && return 0
    out="$(timeout "$APT_TIMEOUT" sudo apt-get install -y -qq "$pkg" 2>&1)"
    if (( $? == 0 )); then return 0; fi
    log_failure_detail "apt install $pkg" "$out"
    return 1
}

# Installs every pending apt package in ONE call (fast — one dependency
# resolution instead of N). If the batch fails (e.g. one bad package name
# would otherwise block everyone else), falls back to installing each
# package individually so one bad name can't take the rest down with it.
install_apt_batch() {
    local pkgs=("$@")
    (( ${#pkgs[@]} == 0 )) && return 0
    local out
    out="$(timeout "$APT_TIMEOUT" sudo apt-get install -y -qq "${pkgs[@]}" 2>&1)"
    if (( $? == 0 )); then
        return 0
    fi
    log_failure_detail "apt batch install (${pkgs[*]})" "$out"
    info "apt batch install hit a problem — retrying each package individually"
    local any_fail=0 pkg
    for pkg in "${pkgs[@]}"; do
        install_apt_one "$pkg" || any_fail=1
    done
    return $any_fail
}

install_go() {
    local pkg="$1" bin="$2" out chain
    command -v go &>/dev/null 2>&1 || { log "go not found — cannot install $pkg"; return 1; }
    chain="$(build_goproxy_chain)"
    out="$(GOPROXY="$chain" GOSUMDB=off timeout "$GO_TIMEOUT" go install -v "${pkg}@latest" 2>&1)"
    if (( $? == 0 )); then return 0; fi
    log_failure_detail "go install $bin ($pkg) [chain: $chain]" "$out"
    return 1
}

install_pip() {
    local mod="$1" out
    command -v pip3 &>/dev/null 2>&1 || { log "pip3 not found — cannot install $mod"; return 1; }
    out="$(timeout "$PIP_TIMEOUT" pip3 install --user --quiet --break-system-packages "$mod" 2>&1)"
    if (( $? == 0 )); then return 0; fi
    log_failure_detail "pip install $mod" "$out"
    return 1
}

install_zap() {
    local out
    if command -v docker &>/dev/null 2>&1; then
        out="$(timeout "$ZAP_TIMEOUT" docker pull ghcr.io/zaproxy/zaproxy:stable 2>&1)"
        if (( $? == 0 )); then return 0; fi
        log_failure_detail "zap (docker pull)" "$out"
    fi
    local ver="2.16.0" dest="$HOME/.local/zap"
    mkdir -p "$dest" && cd "$dest" || return 1
    out="$(timeout "$ZAP_TIMEOUT" curl -fsSL \
        "https://github.com/zaproxy/zaproxy/releases/download/v${ver}/ZAP_${ver}_Linux.tar.gz" \
        -o zap.tgz 2>&1 && tar -xzf zap.tgz && rm zap.tgz)"
    if (( $? != 0 )); then
        log_failure_detail "zap (direct download)" "$out"
        return 1
    fi
    ln -sf "$dest/ZAP_${ver}/zap.sh" "$HOME/.local/bin/zaproxy"
    return 0
}

install_reconftw() {
    local dest="$HOME/.local/reconftw" out
    if [[ ! -d "$dest" ]]; then
        out="$(timeout 120 git clone --depth 1 https://github.com/six2dez/reconftw.git "$dest" 2>&1)"
        if (( $? != 0 )); then
            log_failure_detail "reconftw (git clone)" "$out"
            return 1
        fi
    fi
    out="$(cd "$dest" && timeout "$RECONFTW_TIMEOUT" ./install.sh 2>&1)"
    if (( $? != 0 )); then
        log_failure_detail "reconftw (install.sh)" "$out"
        return 1
    fi
    return 0
}

install_tool() {
    local bin="$1" installer="$2" pkg="$3"
    case "$installer" in
        go)       install_go "$pkg" "$bin" && return 0; return 1 ;;
        pip)      install_pip "$pkg" && return 0; return 1 ;;
        zap)      install_zap && return 0; return 1 ;;
        reconftw) install_reconftw && return 0; return 1 ;;
        skip)     return 2 ;;
        *)        return 1 ;;
    esac
}

# ─────────────────────────────────────────────────────────────────────────────
#  JSON HELPERS
# ─────────────────────────────────────────────────────────────────────────────
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"; s="${s//$'\t'/\\t}"
    echo "$s"
}

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────
main() {
    clear 2>/dev/null || true
    banner
    echo

    section "SYSTEM PROFILE"
    kv "Host"        "$(hostname 2>/dev/null || echo unknown)"
    kv "User"        "${USER:-$(whoami)}"
    kv "Kernel"      "$(uname -sr 2>/dev/null || echo unknown)"
    kv "Shell"       "${SHELL:-/bin/sh}"
    kv "Terminal"    "${COLS} cols"
    kv "Go"          "$(command -v go >/dev/null 2>&1 && go version 2>/dev/null | awk '{print $3}' || echo 'not installed')"
    kv "GOPROXY (configured)" "$(go env GOPROXY 2>/dev/null || echo '')"
    kv "Parallel jobs" "$JOBS"
    kv "JSON output" "$JSON_OUT"
    kv "Log file"    "$LOG_FILE"
    hr "═"

    # ── SUDO PRIMING ──────────────────────────────────────────────────
    section "SUDO PRIMING"
    local need_sudo=0
    for entry in "${TOOLS[@]}"; do
        IFS='|' read -r bin installer pkg cat <<< "$entry"
        if [[ "$installer" == "apt" ]] && ! dpkg -s "$pkg" &>/dev/null 2>&1; then
            need_sudo=1; break
        fi
    done
    if [[ $EUID -eq 0 ]]; then
        kv "Sudo" "running as root — no prompt needed"
    elif (( need_sudo )); then
        info "apt installs pending — requesting sudo password once"
        if sudo -v; then
            ok "sudo credentials cached"
            ( while true; do sudo -n true 2>/dev/null || exit; sleep 50; done ) &
            SUDO_KEEPALIVE_PID=$!
            trap 'kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true' EXIT
            info "refreshing apt package index (once for the whole run)"
            timeout "$APT_TIMEOUT" sudo apt-get update -qq 2>>"$LOG_FILE" || warn_apt_update=1
        else
            fail "sudo authentication failed — apt installs will be skipped"
        fi
    else
        kv "Sudo" "not needed (all apt tools present)"
    fi
    hr "═"

    # ── PHASE 1: DETECTION (condensed) ────────────────────────────────
    section "PHASE 1 · DETECTION"
    local total=${#TOOLS[@]} cur=0
    local -A DETECTED=() INSTALLER=() PKG=() CATEGORY=()
    for entry in "${TOOLS[@]}"; do
        IFS='|' read -r bin installer pkg cat <<< "$entry"
        DETECTED["$bin"]="$(resolve_path "$bin" || true)"
        INSTALLER["$bin"]="$installer"
        PKG["$bin"]="$pkg"
        CATEGORY["$bin"]="$cat"
        (( cur++ ))
        printf "\r  ${C_DIM}scanning (%d/%d) %-20s${C_RESET}\033[K" "$cur" "$total" "$bin"
    done
    echo

    # ── PHASE 2a: APT BATCH ────────────────────────────────────────────
    section "PHASE 2a · APT (batched)"
    APT_PENDING=()
    for entry in "${TOOLS[@]}"; do
        IFS='|' read -r bin installer pkg cat <<< "$entry"
        [[ "$installer" == "apt" && -z "${DETECTED[$bin]}" ]] && APT_PENDING+=("$pkg")
    done
    if (( ${#APT_PENDING[@]} == 0 )); then
        info "nothing to install via apt — all present"
    else
        info "installing ${#APT_PENDING[@]} apt package(s) in one batch: ${APT_PENDING[*]}"
        if install_apt_batch "${APT_PENDING[@]}"; then
            ok "apt batch complete"
        else
            fail "one or more apt packages failed — see $LOG_FILE for the real error"
        fi
    fi
    # Re-resolve all apt-managed bins now that the batch ran
    for entry in "${TOOLS[@]}"; do
        IFS='|' read -r bin installer pkg cat <<< "$entry"
        [[ "$installer" == "apt" ]] && DETECTED["$bin"]="$(resolve_path "$bin" || true)"
    done

    # ── PHASE 2b: GO / PIP / ZAP / RECONFTW (parallel) ─────────────────
    section "PHASE 2b · GO/PIP/HEAVY INSTALLS (parallel, jobs=$JOBS)"
    NONAPT_PENDING=()
    for entry in "${TOOLS[@]}"; do
        IFS='|' read -r bin installer pkg cat <<< "$entry"
        [[ "$installer" == "apt" ]] && continue
        [[ -z "${DETECTED[$bin]}" ]] && NONAPT_PENDING+=("$bin")
    done

    local installed=0 skipped=0 failed=0 manual=0
    for entry in "${TOOLS[@]}"; do
        IFS='|' read -r bin installer pkg cat <<< "$entry"
        [[ "$installer" == "apt" ]] && continue
        [[ -n "${DETECTED[$bin]}" ]] && { skip "$bin already present → ${DETECTED[$bin]}"; (( skipped++ )); }
    done

    if (( ${#NONAPT_PENDING[@]} == 0 )); then
        info "nothing left to install via go/pip/zap/reconftw"
    else
        info "installing ${#NONAPT_PENDING[@]} tool(s): ${NONAPT_PENDING[*]}"
        STATUS_DIR="$(mktemp -d)"
        local running=0 bin
        for bin in "${NONAPT_PENDING[@]}"; do
            (
                if install_tool "$bin" "${INSTALLER[$bin]}" "${PKG[$bin]}"; then
                    echo "OK" > "$STATUS_DIR/$bin"
                else
                    echo "FAIL" > "$STATUS_DIR/$bin"
                fi
            ) &
            running=$(( running + 1 ))
            if (( running >= JOBS )); then
                wait -n
                running=$(( running - 1 ))
            fi
            printf "\r  ${C_DIM}dispatched %d/%d — waiting on in-flight jobs...${C_RESET}\033[K" \
                "$(( ${#NONAPT_PENDING[@]} - ( ${#NONAPT_PENDING[@]} - running ) ))" "${#NONAPT_PENDING[@]}" 2>/dev/null || true
        done
        wait
        echo

        for bin in "${NONAPT_PENDING[@]}"; do
            if [[ -f "$STATUS_DIR/$bin" ]] && [[ "$(cat "$STATUS_DIR/$bin")" == "OK" ]]; then
                local newp; newp="$(resolve_path "$bin" || true)"
                if [[ -n "$newp" ]]; then
                    ok "$bin installed → $newp"
                    DETECTED["$bin"]="$newp"
                    (( installed++ ))
                else
                    fail "$bin install reported success but binary not found in PATH"
                    (( failed++ ))
                fi
            else
                fail "$bin install failed (see $LOG_FILE for the actual error)"
                (( failed++ ))
            fi
        done
        rm -rf "$STATUS_DIR"
    fi

    # ── PHASE 3: VERIFICATION (condensed) ─────────────────────────────
    section "PHASE 3 · VERIFICATION"
    for entry in "${TOOLS[@]}"; do
        IFS='|' read -r bin installer pkg cat <<< "$entry"
        DETECTED["$bin"]="$(resolve_path "$bin" || true)"
    done
    ok "all tools re-verified against PATH"

    # ── PHASE 4: REGISTRY ─────────────────────────────────────────────
    section "PHASE 4 · REGISTRY"
    local json_tmp; json_tmp="$(mktemp)"
    {
        echo "{"
        echo "  \"schema\": \"valhalla-toolsmith/v1\","
        echo "  \"version\": \"$VERSION\","
        echo "  \"generated_at\": \"$(ts)\","
        echo "  \"host\": \"$(json_escape "$(hostname 2>/dev/null || echo unknown)")\","
        echo "  \"platform\": \"$(json_escape "$(uname -sr 2>/dev/null || echo unknown)")\","
        echo "  \"shell\": \"$(json_escape "${SHELL:-/bin/sh}")\","
        echo "  \"go_version\": \"$(json_escape "$(command -v go >/dev/null 2>&1 && go version 2>/dev/null | awk '{print $3}' || echo '' )")\","
        echo "  \"goproxy_chain_used\": \"$(json_escape "$(build_goproxy_chain)")\","
        echo "  \"path_priority\": [\"$HOME/go/bin\", \"$HOME/.local/bin\", \"/usr/local/bin\", \"/usr/bin\", \"/bin\"],"
        echo "  \"tools\": {"
        local first=1
        for entry in "${TOOLS[@]}"; do
            IFS='|' read -r bin installer pkg cat <<< "$entry"
            local p="${DETECTED[$bin]}" v=""
            [[ -n "$p" ]] && v="$(get_version "$p")"
            local status; [[ -n "$p" ]] && status="installed" || status="missing"
            (( first )) || echo ","
            first=0
            printf "    \"%s\": {\n" "$bin"
            printf "      \"status\": \"%s\",\n" "$status"
            printf "      \"path\": \"%s\",\n" "$(json_escape "$p")"
            printf "      \"version\": \"%s\",\n" "$(json_escape "$v")"
            printf "      \"installer\": \"%s\",\n" "$installer"
            printf "      \"package\": \"%s\",\n" "$(json_escape "$pkg")"
            printf "      \"category\": \"%s\"\n" "$(json_escape "$cat")"
            printf "    }"
        done
        echo
        echo "  },"
        echo "  \"summary\": {"
        printf "    \"installed\": %d,\n" "$installed"
        printf "    \"already_present\": %d,\n" "$skipped"
        printf "    \"failed\": %d,\n" "$failed"
        printf "    \"manual_required\": %d\n" "$manual"
        echo "  }"
        echo "}"
    } > "$json_tmp"

    if command -v jq >/dev/null 2>&1 && jq . "$json_tmp" >/dev/null 2>&1; then
        mv "$json_tmp" "$JSON_OUT"
        ok "registry written → $JSON_OUT (validated by jq)"
    else
        mv "$json_tmp" "$JSON_OUT"
        ok "registry written → $JSON_OUT"
    fi

    # ── ARSENAL STATUS ────────────────────────────────────────────────
    section "ARSENAL STATUS"
    local present_now=0 missing_now=0
    for entry in "${TOOLS[@]}"; do
        IFS='|' read -r bin installer pkg cat <<< "$entry"
        local p="${DETECTED[$bin]}"
        if [[ -n "$p" ]]; then
            present_now=$((present_now+1))
            local v; v="$(get_version "$p")"
            printf "  ${C_GRN}✓${C_RESET} %-18s ${C_DIM}%-10s${C_RESET} %s\n" \
                "$bin" "[$cat]" "${p}${v:+  ·  $v}"
        else
            missing_now=$((missing_now+1))
            printf "  ${C_RED}✗${C_RESET} %-18s ${C_DIM}%-10s${C_RESET} ${C_RED}MISSING${C_RESET}  (${installer}: ${pkg})\n" \
                "$bin" "[$cat]"
        fi
    done
    echo
    hr "═"
    kv "Installed this run" "$installed"
    kv "Already present"    "$skipped"
    kv "Failed"             "$failed"
    kv "Total available"    "${present_now}/${#TOOLS[@]}"
    kv "Registry"           "$JSON_OUT"
    kv "Log"                "$LOG_FILE"
    hr "═"
    echo
    if (( missing_now > 0 )); then
        printf "  ${C_YEL}${C_BOLD}Some tools are still missing. Just re-run this script — ${C_RESET}\n"
        printf "  ${C_YEL}${C_BOLD}it will only retry what's missing and skip everything else.${C_RESET}\n"
        printf "  ${C_YEL}Check %s for the actual error behind each failure.${C_RESET}\n" "$LOG_FILE"
    else
        printf "  ${C_ORANGE}${C_BOLD}⚔  THE FORGE IS COLD. THE ARSENAL IS READY.  ⚔${C_RESET}\n"
    fi
    echo
}

main "$@"
