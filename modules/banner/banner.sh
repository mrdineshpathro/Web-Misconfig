#!/bin/sh
# banner.sh - fallback banner printer used when NASM is not installed.
# Keeps output byte-identical to modules/banner/banner.asm and to the banner
# string in wmscore/banner.py. Part of WebMisconfigurationScanner.
#
# Usage: ./banner.sh [--json] [--file PATH]

banner() {
cat <<'EOF'
==========================================
  WEB MISCONFIGURATION SCANNER
  Made by: mrdineshpathro
  GitHub:        https://github.com/mrdineshpathro
  Instagram:     https://www.instagram.com/mr_dineshpatro
  Buy Me a Coffee: buymeacoffee.com/mrdineshpathro
==========================================
EOF
}

case "$1" in
  --json)
    # Escape backslashes/quotes and join every line with a literal \n so the
    # result is a valid single-line JSON string.
    escaped=$(banner | awk '
      BEGIN { ORS = "" }
      {
        line = $0
        gsub(/\\/, "\\\\", line)
        gsub(/"/, "\\\"", line)
        if (NR > 1) printf "\\n"
        printf "%s", line
      }')
    printf '{"banner":"%s"}\n' "$escaped"
    ;;
  --file)
    [ -n "$2" ] || { echo "--file needs a path" >&2; exit 1; }
    banner > "$2" || exit 1
    ;;
  *)
    banner
    ;;
esac
