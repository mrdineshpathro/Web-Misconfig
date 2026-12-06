#!/usr/bin/env bash
# ============================================================================
#  check_modules.sh - verify every module answers with valid JSON
#
#  Starts the misconfigured mock site, runs each module exactly the way
#  main.py does, and validates the output with python's json parser.
#
#  Usage:  ./tests/check_modules.sh [target]
#  Exit:   0 when every *available* module produced JSON, 1 otherwise.
#          Modules whose toolchain is missing are reported as SKIP, not FAIL.
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    G=$'\033[38;5;48m'; R=$'\033[38;5;203m'; Y=$'\033[38;5;221m'; C=$'\033[38;5;51m'
    D=$'\033[2m'; N=$'\033[0m'
else
    G=''; R=''; Y=''; C=''; D=''; N=''
fi

PASS=0; FAIL=0; SKIP=0

# run_check <label> <timeout-seconds> <command...>
# Runs the command with $CTX on stdin, validates stdout, updates the counters
# in the *current* shell (no subshell, so the tally is accurate).
run_check() {
    local label="$1" timeout_s="$2"
    shift 2
    local out err rc
    out="$(printf '%s' "$CTX" | timeout "$timeout_s" "$@" 2>/tmp/wms_check_err)"
    rc=$?
    err="$(cat /tmp/wms_check_err 2>/dev/null)"
    if printf '%s' "$out" | python3 tests/_validate_json.py >/tmp/wms_check_ok 2>&1; then
        printf '  %s[PASS]%s %-12s %s%s%s\n' "$G" "$N" "$label" "$D" "$(cat /tmp/wms_check_ok)" "$N"
        PASS=$((PASS + 1))
    else
        printf '  %s[FAIL]%s %-12s %s\n' "$R" "$N" "$label" "$(tail -1 /tmp/wms_check_ok)"
        printf '         %s%.140s\n' "$D" "$(printf '%s' "$out" | head -c 140)"
        [ -n "$err" ] && printf '         %sstderr: %.140s\n' "$D" "$(tail -1 <<<"$err")"
        printf '         exit code %d%s\n' "$rc" "$N"
        FAIL=$((FAIL + 1))
    fi
}

skip() {
    printf '  %s[SKIP]%s %-12s %s\n' "$Y" "$N" "$1" "$2"
    SKIP=$((SKIP + 1))
}

# ---------------------------------------------------------------- mock target
STARTED_MOCK=0
TARGET="${1:-}"
if [ -z "$TARGET" ]; then
    PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
    python3 tests/mock_server.py --port "$PORT" --no-https >/dev/null 2>&1 &
    MOCK_PID=$!
    STARTED_MOCK=1
    for _ in $(seq 1 50); do
        if python3 -c "import socket,sys;s=socket.socket();sys.exit(0 if not s.connect_ex(('127.0.0.1',$PORT)) else 1)"; then
            break
        fi
        sleep 0.1
    done
    TARGET="http://127.0.0.1:$PORT/"
    trap '[ "$STARTED_MOCK" = 1 ] && kill $MOCK_PID 2>/dev/null' EXIT
fi

echo
printf '  %sModule JSON self-check%s  target=%s\n' "$C" "$N" "$TARGET"
printf '  %s%s%s\n' "$D" "--------------------------------------------------------------" "$N"

CTX=$(printf '{"target":"%s","timeout":8,"threads":8,"rate_limit":20,"host":"127.0.0.1","port":8080,"scheme":"http"}' "$TARGET")

# --- compiled modules -------------------------------------------------------
if [ -x build/portcheck ]; then
    export PORTCHECK_PORTS=8080,22,9 PORTCHECK_TIMEOUT_MS=800
    run_check portcheck 60 build/portcheck "$TARGET"
    unset PORTCHECK_PORTS PORTCHECK_TIMEOUT_MS
else
    skip "portcheck" "build/portcheck missing - run: make c"
fi

if [ -x build/timing ]; then
    run_check timing 120 build/timing
else
    skip "timing" "build/timing missing - run: make cpp"
fi

if [ -x build/pathfinder ]; then
    run_check pathfinder 180 build/pathfinder
else
    skip "pathfinder" "build/pathfinder missing - run: make go"
fi

if [ -x build/tlscheck ]; then
    # TLS handshake against the mock site only works over https; a plain HTTP
    # target must still produce a well-formed "unreachable" JSON answer.
    run_check tlscheck 120 build/tlscheck
else
    skip "tlscheck" "build/tlscheck missing - run: make rust"
fi

if [ -x build/banner ]; then
    if [ "$(build/banner)" = "$(python3 -c 'from wmscore.banner import BANNER_ART;print(BANNER_ART)')" ]; then
        printf '  %s[PASS]%s %-12s banner matches wmscore/banner.py\n' "$G" "$N" "banner"
        PASS=$((PASS + 1))
    else
        printf '  %s[FAIL]%s %-12s banner text differs from wmscore/banner.py\n' "$R" "$N" "banner"
        FAIL=$((FAIL + 1))
    fi
else
    # The shell fallback must still be byte-identical.
    if [ "$(modules/banner/banner.sh)" = "$(python3 -c 'from wmscore.banner import BANNER_ART;print(BANNER_ART)')" ]; then
        printf '  %s[PASS]%s %-12s banner.sh fallback matches (nasm not installed)\n' "$G" "$N" "banner.sh"
        PASS=$((PASS + 1))
    else
        printf '  %s[FAIL]%s %-12s banner.sh output differs\n' "$R" "$N" "banner.sh"
        FAIL=$((FAIL + 1))
    fi
    skip "banner" "build/banner missing - run: make asm"
fi

# --- script modules ---------------------------------------------------------
if command -v node >/dev/null 2>&1 && node -e 'process.exit(typeof fetch==="function"?0:1)' 2>/dev/null; then
    run_check jscheck 120 node modules/jscheck/jscheck.js
else
    skip "jscheck" "node >= 18 with global fetch required"
fi

if command -v perl >/dev/null 2>&1; then
    run_check robots 120 perl modules/robots/robots_parser.pl
else
    skip "robots" "perl not installed"
fi

if command -v ruby >/dev/null 2>&1; then
    run_check cors 120 ruby modules/cors/cors_check.rb
else
    skip "cors" "ruby not installed"
fi

if command -v php >/dev/null 2>&1; then
    run_check php 180 php modules/php/phpcheck.php
else
    skip "php" "php-cli not installed"
fi

if command -v pwsh >/dev/null 2>&1; then
    run_check ps 180 pwsh -NoProfile -NonInteractive -File modules/ps/checks.ps1
else
    skip "ps" "pwsh not installed"
fi

printf '  %s%s%s\n' "$D" "--------------------------------------------------------------" "$N"
printf '  %d passed, %d failed, %d skipped\n\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ] || exit 1
