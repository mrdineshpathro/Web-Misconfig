#!/usr/bin/env bash
# Kali integration gate: run by `make kali-check` and by CI.
#   1. policy: class 4/5 tools must be unreachable from every public entry point
#   2. no shell execution anywhere in wmscore/kali
#   3. the offline Kali suite (fixtures + fake tools, no network)
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PYTHON:-python3}"
printf '\033[38;5;51m[kali]\033[0m policy gate\n'
$PY - "$@" <<'PYEOF'
from wmscore.kali import policy
for name in ("sqlmap", "hydra", "metasploit", "wpscan", "responder", "nikto"):
    try:
        policy.require_executable(name)
    except policy.RefusedTool:
        continue
    raise SystemExit(f"POLICY BREACH: {name} was accepted")
runnable = len(policy.executable_registry())
print(f"  policy ok: {runnable} runnable, {len(policy.TOOLS) - runnable} refused")
PYEOF
printf '\033[38;5;51m[kali]\033[0m no shell execution\n'
if grep -rn "shell=True\|os.system(" wmscore/kali/; then
    echo "  shell execution is forbidden in wmscore/kali" >&2
    exit 1
fi
echo "  confirmed"
printf '\033[38;5;51m[kali]\033[0m offline suite\n'
$PY -m unittest tests.test_kali "${@:2}"
