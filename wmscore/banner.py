"""Banner rendering and pretty console output.

The banner text is the single source of truth used by the Python CLI, by the
HTML/TEXT/JSON reporters and by the NASM `banner` binary (which prints an
identical ASCII block). Colour is disabled automatically when stdout is not a
TTY or when NO_COLOR is set, so piped output stays clean.
"""

import os
import sys

# The required ASCII art. Keep this in sync with modules/banner/banner.asm.
BANNER_ART = r"""==========================================
  WEB MISCONFIGURATION SCANNER
  Made by: mrdineshpathro
  GitHub:        https://github.com/mrdineshpathro
  Instagram:     https://www.instagram.com/mr_dineshpatro
  Buy Me a Coffee: buymeacoffee.com/mrdineshpathro
=========================================="""

# Colour palette (matches the project logo: neon green + cyan on dark navy).
GREEN = "\033[38;5;48m"
CYAN = "\033[38;5;51m"
NAVY = "\033[48;5;17m"
DIM = "\033[2m"
BOLD = "\033[1m"
RED = "\033[38;5;203m"
YELLOW = "\033[38;5;221m"
BLUE = "\033[38;5;75m"
RESET = "\033[0m"


def color_enabled() -> bool:
    """Return True when ANSI colour should be emitted."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("WMS_FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"{code}{text}{RESET}" if color_enabled() else text


def banner(plain: bool = False) -> str:
    """Return the startup banner.

    Colour is applied unless `plain=True`; piped output stays readable because
    every caller that writes to a file/report uses BANNER_ART or plain=True.
    """
    if plain:
        return BANNER_ART
    lines = BANNER_ART.splitlines()
    out = []
    for line in lines:
        if line.startswith("==="):
            out.append(_c(CYAN, line))
        elif "Made by" in line or "Buy Me" in line:
            out.append(_c(GREEN, line))
        elif "WEB MISCONFIGURATION" in line:
            out.append(_c(BOLD + GREEN, line))
        else:
            out.append(_c(CYAN, line))
    return "\n".join(out)


def print_banner(stream=None):
    """Print the banner (stdout by default, stderr for machine-readable runs)."""
    import sys
    out = stream or sys.stdout
    print(banner(), file=out)
    print(file=out)


# ----- lightweight logging helpers -------------------------------------------
def info(msg: str):
    print(f"{_c(BLUE, '[*]')} {msg}")


def good(msg: str):
    print(f"{_c(GREEN, '[+]')} {msg}")


def warn(msg: str):
    print(f"{_c(YELLOW, '[!]')} {msg}", file=sys.stderr)


def error(msg: str):
    print(f"{_c(RED, '[x]')} {msg}", file=sys.stderr)


def found(msg: str):
    print(f"{_c(RED, '[FINDING]')} {msg}")
