#!/usr/bin/env bash
# ============================================================================
#  install.sh - WebMisconfigurationScanner installer for Kali Linux / Debian
#  by mrdineshpathro (https://github.com/mrdineshpathro)
#
#  What it does:
#    1. checks the OS looks like Kali/Debian (warns, does not refuse, on others)
#    2. installs the required packages with apt (python3, gcc, g++, make, curl...)
#    3. installs the optional toolchains (golang, rustc, nasm, nodejs, perl
#       modules, ruby, php-cli, powershell) unless --minimal is given
#    4. compiles every module it can through the Makefile
#    5. creates the `webmisconfig` launcher in /usr/local/bin
#    6. runs a self-check so you know exactly which modules are ready
#
#  Usage:
#    sudo ./install.sh                 # full install (recommended)
#    sudo ./install.sh --minimal       # python + C/C++ only
#    sudo ./install.sh --no-apt        # skip apt (offline / already installed)
#    sudo ./install.sh --with-kali     # also install nmap, sslscan, whatweb
#                                      #   (read-only cross-check tools, opt-in)
#    sudo ./install.sh --prefix /opt   # install location (default: repo dir)
#    ./install.sh --help
#
#  The script is idempotent: running it twice is safe.
# ============================================================================
set -Eeuo pipefail

# ---------------------------------------------------------------- cosmetics
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    G=$'\033[38;5;48m'; C=$'\033[38;5;51m'; Y=$'\033[38;5;221m'
    R=$'\033[38;5;203m'; D=$'\033[2m'; N=$'\033[0m'
else
    G=''; C=''; Y=''; R=''; D=''; N=''
fi

BANNER=$(cat <<'EOF'
==========================================
  WEB MISCONFIGURATION SCANNER
  Made by: mrdineshpathro
  GitHub:        https://github.com/mrdineshpathro
  Instagram:     https://www.instagram.com/mr_dineshpatro
  Buy Me a Coffee: buymeacoffee.com/mrdineshpathro
==========================================
EOF
)

say()   { printf '%s[*]%s %s\n' "$C" "$N" "$*"; }
ok()    { printf '%s[+]%s %s\n' "$G" "$N" "$*"; }
warn()  { printf '%s[!]%s %s\n' "$Y" "$N" "$*" >&2; }
fail()  { printf '%s[x]%s %s\n' "$R" "$N" "$*" >&2; }
step()  { printf '\n%s==>%s %s\n' "$C" "$N" "$*"; }

trap 'fail "install failed at line $LINENO (exit $?)"; exit 1' ERR

# ------------------------------------------------------------------ options
MINIMAL=0
DO_APT=1
SKIP_LAUNCHER=0
PREFIX=""
for arg in "$@"; do
    case "$arg" in
        --minimal)      MINIMAL=1 ;;
        --with-kali)    WITH_KALI=1 ;;
        --no-apt)       DO_APT=0 ;;
        --no-launcher)  SKIP_LAUNCHER=1 ;;
        --prefix)       shift; PREFIX="${1:-}" ;;   # handled below as well
        --prefix=*)     PREFIX="${arg#*=}" ;;
        -h|--help)
            grep '^#' "$0" | sed 's/^# \{0,1\}//' | sed -n '2,30p'
            exit 0 ;;
        *) warn "unknown option: $arg (ignored)" ;;
    esac
done
# second pass so "--prefix /opt" works without reordering
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="${2:-}"; shift 2 ;;
        *) shift ;;
    esac
done

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${PREFIX:-$SRC_DIR}"

printf '%s\n' "$BANNER"

# ------------------------------------------------------------------ 1. OS
step "Checking the operating system"
OS_ID="unknown"; OS_NAME="unknown"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-unknown}"; OS_NAME="${PRETTY_NAME:-unknown}"
fi
WITH_KALI="${WITH_KALI:-0}"
if [ "$OS_ID" = "kali" ]; then
    ok "Kali Linux detected ($OS_NAME)"
elif [ "$OS_ID" = "debian" ] || [ "$OS_ID" = "ubuntu" ] || [ "$OS_ID" = "parrot" ]; then
    ok "${OS_NAME} detected (Debian family: apt works)"
else
    warn "This does not look like Kali/Debian ($OS_NAME)."
    warn "apt may fail; the Python scanner and script modules still work."
fi

if [ "$(id -u)" -ne 0 ] && [ "$DO_APT" -eq 1 ]; then
    warn "Not running as root: apt installs will be skipped."
    warn "Re-run with: sudo ./install.sh"
    DO_APT=0
fi

if ! command -v python3 >/dev/null 2>&1; then
    fail "python3 is required. Install it first: apt install python3"
    exit 1
fi
ok "python3 $(python3 -c 'import platform;print(platform.python_version())')"

# ------------------------------------------------- 1b. Kali cross-check tools
# These are READ-ONLY corroborators (nmap, sslscan, whatweb). They are never
# installed silently: we detect, report, and only install with --with-kali.
step "Checking Kali cross-check tools (optional)"
KALI_TOOLS=(nmap sslscan whatweb)
KALI_MISSING=()
for tool in "${KALI_TOOLS[@]}"; do
    if command -v "$tool" >/dev/null 2>&1; then
        ok "$tool found"
    else
        KALI_MISSING+=("$tool")
    fi
done
if [ "${#KALI_MISSING[@]}" -gt 0 ]; then
    if [ "$WITH_KALI" -eq 1 ] && [ "$DO_APT" -eq 1 ]; then
        ok "installing: ${KALI_MISSING[*]}"
        apt-get update -qq || true
        for pkg in "${KALI_MISSING[@]}"; do
            if apt-get install -y -qq --no-install-recommends "$pkg" >/dev/null 2>&1; then
                ok "$pkg installed"
            else
                warn "could not install $pkg (the scanner works without it)"
            fi
        done
    else
        warn "missing: ${KALI_MISSING[*]} (the scanner works without them)"
        warn "enable cross-checks with: sudo ./install.sh --with-kali"
    fi
fi
warn "refused by policy, never installed or run: sqlmap nikto nuclei hydra msf"

# ------------------------------------------------------------- 2. apt packages
REQUIRED_PKGS=(
    python3 python3-pip
    build-essential gcc g++ make pkg-config
    curl ca-certificates
)
OPTIONAL_PKGS=(
    nasm                    # banner.asm
    golang-go               # pathfinder.go
    rustc cargo             # tlscheck.rs
    nodejs npm              # jscheck.js
    perl libio-socket-ssl-perl libjson-pp-perl   # robots_parser.pl
    ruby                    # cors_check.rb
    php-cli php-curl        # phpcheck.php
    sqlite3                 # query scan_results.db
    libssl-dev              # TLS support in the C++ timing module
    jq                      # convenient JSON inspection
    git                     # update the tool later
)

if [ "$DO_APT" -eq 1 ]; then
    step "Installing required packages (apt)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || warn "apt-get update failed - continuing with cached lists"
    # install one by one: a single unavailable package must not abort everything
    for pkg in "${REQUIRED_PKGS[@]}"; do
        if dpkg -s "$pkg" >/dev/null 2>&1; then
            printf '    %s[have]%s %s\n' "$D" "$N" "$pkg"
        elif apt-get install -y -qq --no-install-recommends "$pkg" >/dev/null 2>&1; then
            printf '    %s[new ]%s %s\n' "$G" "$N" "$pkg"
        else
            printf '    %s[fail]%s %s\n' "$R" "$N" "$pkg"
            [ "$pkg" = "python3" ] && { fail "cannot continue without python3"; exit 1; }
        fi
    done

    if [ "$MINIMAL" -eq 0 ]; then
        step "Installing optional toolchains (skip with --minimal)"
        for pkg in "${OPTIONAL_PKGS[@]}"; do
            if dpkg -s "$pkg" >/dev/null 2>&1; then
                printf '    %s[have]%s %s\n' "$D" "$N" "$pkg"
            elif apt-get install -y -qq --no-install-recommends "$pkg" >/dev/null 2>&1; then
                printf '    %s[new ]%s %s\n' "$G" "$N" "$pkg"
            else
                printf '    %s[skip]%s %s %s(not available in this repo)%s\n' \
                    "$Y" "$N" "$pkg" "$D" "$N"
            fi
        done
    else
        warn "--minimal: optional toolchains not installed"
    fi
else
    warn "apt step skipped (--no-apt or not root)"
fi

# ---------------------------------------------- 3. PowerShell 7 (optional)
step "Checking PowerShell (optional header module)"
if command -v pwsh >/dev/null 2>&1; then
    ok "pwsh $(pwsh -NoProfile -Command '$PSVersionTable.PSVersion.ToString()' 2>/dev/null || echo present)"
elif [ "$DO_APT" -eq 1 ] && [ "$MINIMAL" -eq 0 ]; then
    if apt-get install -y -qq powershell >/dev/null 2>&1; then
        ok "PowerShell installed from the Kali repository"
    else
        warn "PowerShell is not in this apt source."
        warn "Optional manual install (Microsoft repo):"
        warn "  curl -sSL https://packages.microsoft.com/config/debian/12/packages-microsoft-prod.deb -o /tmp/pmc.deb"
        warn "  dpkg -i /tmp/pmc.deb && apt-get update && apt-get install -y powershell"
        warn "The 'ps' module will be skipped until then - the scan is unaffected."
    fi
else
    warn "pwsh not found - the 'ps' module will be skipped (scan unaffected)"
fi

# ------------------------------------------------------- 4. compile modules
step "Compiling native modules"
cd "$INSTALL_DIR"
if command -v make >/dev/null 2>&1; then
    make all || warn "some modules could not be built - they will be skipped"
else
    warn "make not available - compiling what we can directly"
    [ -d build ] || mkdir -p build
    command -v gcc >/dev/null && gcc -O2 -o build/portcheck modules/portcheck/portcheck.c || true
    command -v g++ >/dev/null && g++ -O2 -std=c++17 -o build/timing modules/timing/timing.cpp -lssl -lcrypto 2>/dev/null \
        || { command -v g++ >/dev/null && g++ -O2 -std=c++17 -o build/timing modules/timing/timing.cpp || true; }
    command -v go   >/dev/null && go build -o build/pathfinder modules/pathfinder/pathfinder.go || true
    command -v rustc>/dev/null && rustc -O -o build/tlscheck modules/tlscheck/tlscheck.rs || true
    if command -v nasm >/dev/null && command -v ld >/dev/null; then
        nasm -f elf64 -o build/banner.o modules/banner/banner.asm && \
            ld -o build/banner build/banner.o || true
    fi
fi

# --------------------------------------------------------------- 5. launcher
step "Creating the launcher command"
if [ "$SKIP_LAUNCHER" -eq 0 ]; then
    chmod +x "$INSTALL_DIR/main.py" "$INSTALL_DIR/modules/banner/banner.sh" 2>/dev/null || true
    LAUNCHER_BODY=$(cat <<EOF
#!/usr/bin/env bash
# webmisconfig - launcher generated by install.sh
# Runs the Web Misconfiguration Scanner from its installation directory.
exec python3 "$INSTALL_DIR/main.py" "\$@"
EOF
)
    LAUNCH_PATH="/usr/local/bin/webmisconfig"
    if [ -w /usr/local/bin ] || [ "$(id -u)" -eq 0 ]; then
        printf '%s\n' "$LAUNCHER_BODY" > "$LAUNCH_PATH"
        chmod +x "$LAUNCH_PATH"
        ok "installed $LAUNCH_PATH"
    else
        printf '%s\n' "$LAUNCHER_BODY" > "$INSTALL_DIR/webmisconfig"
        chmod +x "$INSTALL_DIR/webmisconfig"
        warn "no write access to /usr/local/bin; launcher created at $INSTALL_DIR/webmisconfig"
        warn "add it to PATH:  export PATH=\"$INSTALL_DIR:\$PATH\""
    fi
    # short alias, only if it does not already exist (never clobber a tool)
    if [ ! -e /usr/local/bin/wms ] && { [ -w /usr/local/bin ] || [ "$(id -u)" -eq 0 ]; }; then
        ln -sf "$LAUNCH_PATH" /usr/local/bin/wms
        ok "alias wms -> webmisconfig"
    fi
else
    warn "launcher creation skipped (--no-launcher)"
fi

# ------------------------------------------------------------- 6. self-check
step "Self-check"
python3 "$INSTALL_DIR/main.py" --list-modules || warn "module listing failed"
python3 - <<'PY' || true
import sys, os
sys.path.insert(0, os.environ.get("WMS_HOME", "."))
from wmscore import logo
if not os.path.isdir("logo"):
    for p in logo.write_assets():
        print(f"    generated {p}")
PY

printf '\n%s%s%s\n' "$G" "Installation complete." "$N"
cat <<EOF

  Run it:
    ${C}webmisconfig -u https://example.com${N}                     # interactive auth prompt
    ${C}webmisconfig -u https://example.com --i-have-permission${N}  # non-interactive
    ${C}webmisconfig -u https://example.com -o reports/report.html${N}
    ${C}python3 main.py --list-modules${N}                           # module status
    ${C}sqlite3 scan_results.db < sql/summary_queries.sql${N}         # query results

  Authorized testing only. Read docs/DISCLAIMER.md before your first scan.

  GitHub:          https://github.com/mrdineshpathro
  Instagram:       https://www.instagram.com/mr_dineshpatro
  Buy Me a Coffee: https://buymeacoffee.com/mrdineshpathro
EOF
