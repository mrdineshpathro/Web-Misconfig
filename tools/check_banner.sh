#!/usr/bin/env bash
# ============================================================================
#  check_banner.sh - make sure every banner implementation prints the same text
#
#  Compares:
#    wmscore/banner.py : BANNER_ART
#    modules/banner/banner.sh
#    build/banner (NASM), when it has been compiled
#    the banner embedded in docs/example-report.txt (when present)
#
#  Usage: ./tools/check_banner.sh
# ============================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

G=$'\033[38;5;48m'; R=$'\033[38;5;203m'; Y=$'\033[38;5;221m'; N=$'\033[0m'
[ -t 1 ] || { G=''; R=''; Y=''; N=''; }

fail=0
reference="$(python3 -c 'from wmscore.banner import BANNER_ART; print(BANNER_ART)')"

compare() {  # $1 = label, $2 = actual text
    if [ "$1" = "ref" ]; then return; fi
    if [ "$2" = "$reference" ]; then
        printf '  %s[ok]%s   %s\n' "$G" "$N" "$1"
    else
        printf '  %s[FAIL]%s %s\n' "$R" "$N" "$1"
        diff <(printf '%s\n' "$reference") <(printf '%s\n' "$2") | head -10
        fail=1
    fi
}

printf '\n  Banner consistency check\n  %s----------------------------------------%s\n' "$Y" "$N"
compare "wmscore/banner.py (reference)" "$reference"
compare "modules/banner/banner.sh" "$(modules/banner/banner.sh)"

if [ -x build/banner ]; then
    compare "build/banner (NASM)" "$(build/banner)"
else
    printf '  %s[skip]%s build/banner not built (nasm missing?) - banner.sh covers it\n' "$Y" "$N"
fi

if [ -f docs/example-report.txt ]; then
    embedded="$(sed -n '/^=====/,/^=====/p' docs/example-report.txt | head -7)"
    compare "docs/example-report.txt" "$embedded"
fi

printf '  %s----------------------------------------%s\n' "$Y" "$N"
if [ "$fail" -eq 0 ]; then
    printf '  %sAll banner implementations match.%s\n\n' "$G" "$N"
else
    printf '  %sBanner mismatch - fix before release.%s\n\n' "$R" "$N"
fi
exit "$fail"
