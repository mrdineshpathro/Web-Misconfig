#!/usr/bin/env python3
"""Turn a captured CI log into GitHub Actions annotations.

GitHub exposes annotations through the checks API, which is readable from
anywhere, while raw job logs live on a blob host that may be blocked. This
helper makes CI failures self-describing: every interesting line of a failed
step becomes a ::error:: annotation.

Usage: python3 tools/annotate_failures.py /tmp/check.log [more.log ...]
"""
import os
import sys

MARKERS = ("[FAIL]", "error", "Error", "ERROR", "Traceback", "undefined",
           "cannot", "not found", "invalid", "panic", "exit code")
LIMIT = 40          # GitHub caps annotations per step; stay well below


def main(paths: list) -> int:
    emitted = 0
    for path in paths:
        if not os.path.exists(path):
            continue
        title = os.path.basename(path)
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                text = line.rstrip()
                if not text or not any(m in text for m in MARKERS):
                    continue
                # ::error:: needs newlines escaped and the message kept short
                message = text.strip().replace("%", "%25").replace("\r", "").replace("\n", "%0A")
                print(f"::error title={title}::{message[:900]}")
                emitted += 1
                if emitted >= LIMIT:
                    print("::error title=annotate::annotation limit reached, see the step log")
                    return 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
