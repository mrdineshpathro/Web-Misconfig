#!/usr/bin/env python3
"""WebMisconfigScanner - orchestrator / CLI.

AUTHORIZED TESTING ONLY. The tool refuses to start without an explicit
authorisation confirmation and only performs non-destructive configuration
probes (HTTP status codes, headers and TLS handshakes).

Quick start:
    python3 main.py -u https://example.com --i-have-permission
    python3 main.py -u https://example.com -o reports/report.html
    python3 main.py --list-modules
"""

import argparse
import getpass
import os
import sys
import threading
import time

from wmscore import TOOL_NAME, __version__
from wmscore import banner as ui
from wmscore.checks import (check_cookies, check_directory_listing,
                            check_redirect, check_security_headers,
                            check_server_banner)
from wmscore.db import DEFAULT_DB, quick_summary, record
from wmscore.findings import (SEVERITY_ORDER, counts, dedupe, grade,
                              risk_score, sort_findings)
from wmscore.http_util import Client
from wmscore.report import build_result, to_text, write_report
from wmscore.runner import (GROUPS, SPECS, availability, build_all,
                            resolve_modules, run_selected)
from wmscore.target import TargetError, is_private_host, parse_target

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_THRESHOLD = 2
EXIT_INTERRUPT = 130


# ---------------------------------------------------------------------------
# Progress bar
# ---------------------------------------------------------------------------
class Progress:
    """Thread-safe single-line progress bar with a spinner fallback."""

    SPINNER = "|/-\\"

    def __init__(self, total: int, label: str = "Scanning", enabled: bool = True):
        self.total = max(1, total)
        self.done = 0
        self.label = label
        self.enabled = enabled and sys.stdout.isatty()
        self.start = time.monotonic()
        self._lock = threading.Lock()
        self._msg = ""
        self._spin = 0

    def set_message(self, msg: str):
        self._msg = msg

    def advance(self, msg: str = ""):
        with self._lock:
            self.done = min(self.total, self.done + 1)
            if msg:
                self._msg = msg
            self._render()

    def _render(self):
        if not self.enabled:
            return
        width = 28
        frac = self.done / self.total
        filled = int(width * frac)
        bar = "#" * filled + "-" * (width - filled)
        pct = int(frac * 100)
        elapsed = time.monotonic() - self.start
        spin = self.SPINNER[self._spin % len(self.SPINNER)]
        self._spin += 1
        msg = self._msg[:44]
        line = f"\r  {ui.CYAN}{spin}{ui.RESET} [{bar}] {pct:3d}% {self.done}/{self.total} " \
               f"{ui.DIM}{elapsed:5.1f}s{ui.RESET} {msg:<44}"
        sys.stdout.write(line)
        sys.stdout.flush()

    def finish(self):
        if not self.enabled:
            return
        self.done = self.total
        self._render()
        sys.stdout.write("\n")
        sys.stdout.flush()


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
EPILOG = """examples:
  python3 main.py -u https://example.com --i-have-permission
  python3 main.py -u https://example.com -o reports/report.html --threads 12
  python3 main.py -u https://example.com -o report.json --modules tls cors js
  python3 main.py -u https://example.com --rate-limit 5 --timeout 15 --verbose
  python3 main.py --list-modules
  python3 main.py --show-stats

Made by mrdineshpathro - github.com/mrdineshpathro
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="main.py",
        description=f"{TOOL_NAME} v{__version__} - safe web configuration auditor "
                    "for authorized security testing only.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-u", "--url", help="target URL, e.g. https://example.com")
    p.add_argument("-o", "--output",
                   help="report path; extension picks the format: "
                        ".txt (default), .json or .html")
    p.add_argument("--threads", type=int, default=8,
                   help="worker threads for concurrent probes (default: 8)")
    p.add_argument("--timeout", type=float, default=10.0,
                   help="per-request timeout in seconds (default: 10)")
    p.add_argument("--rate-limit", type=float, default=20.0,
                   help="max HTTP requests per second, 0 = unlimited (default: 20)")
    p.add_argument("--modules", nargs="+", metavar="MOD",
                   help=f"modules or groups to run. Groups: {', '.join(GROUPS)}. "
                        f"Modules: {', '.join(SPECS)}")
    p.add_argument("--exclude", nargs="+", metavar="MOD",
                   help="modules/groups to skip")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="show every request and module stderr")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="only print the final summary (no progress bar)")
    p.add_argument("--i-have-permission", action="store_true",
                   help="confirm you are authorized to test this target "
                        "(skips the interactive prompt)")
    p.add_argument("--allow-private", action="store_true",
                   help="allow scanning private/loopback addresses "
                        "(refused by default)")
    p.add_argument("--no-db", action="store_true",
                   help="do not store results in scan_results.db")
    p.add_argument("--db", default=DEFAULT_DB, help="path to the SQLite database")
    p.add_argument("--fail-on", choices=["none"] + list(reversed(SEVERITY_ORDER)),
                   default="none",
                   help="exit with code 2 when a finding at/above this severity exists")
    p.add_argument("--list-modules", action="store_true",
                   help="show module availability and exit")
    p.add_argument("--build", action="store_true",
                   help="compile the native modules (C/C++/Go/Rust/NASM) and exit")
    p.add_argument("--show-stats", action="store_true",
                   help="print the last 20 scans from the database and exit")
    p.add_argument("--version", action="version",
                   version=f"{TOOL_NAME} {__version__}")
    return p


# ---------------------------------------------------------------------------
# Authorisation gate
# ---------------------------------------------------------------------------
def authorize(args, target) -> str:
    """Return an authorisation string, or raise PermissionError."""
    try:
        who = os.environ.get("USER") or getpass.getuser()
    except Exception:  # noqa: BLE001 - no passwd entry in some containers
        who = "operator"
    if args.i_have_permission:
        return f"confirmed via --i-have-permission by {who}"

    if not sys.stdin.isatty():
        raise PermissionError(
            "Non-interactive session: you must pass --i-have-permission to confirm "
            "that you are authorised to test this target."
        )

    print(ui._c(ui.YELLOW, "\n  AUTHORIZATION CONFIRMATION"))
    print("  " + "-" * 66)
    print(f"  Target     : {target.root_url}")
    print("  Only scan systems you own or have WRITTEN permission to test.")
    print("  Unauthorized scanning is illegal in most jurisdictions.")
    print("  " + "-" * 66)
    try:
        answer = input('  Type "yes" (and press Enter) to confirm authorization: ')
    except (EOFError, KeyboardInterrupt):
        raise PermissionError("authorisation not confirmed")
    if answer.strip().lower() != "yes":
        raise PermissionError("authorisation not confirmed (type 'yes' in full)")
    return f"interactive confirmation by {who}"


# ---------------------------------------------------------------------------
# Python-native phase
# ---------------------------------------------------------------------------
def run_native_checks(client: Client, target, progress: Progress, verbose: bool):
    """Header/cookie/redirect/listing checks implemented in pure Python."""
    findings = []
    progress.set_message("python-core")

    main_resp = client.get(target.root_url)
    if not main_resp.ok:
        ui.warn(f"primary request failed: {main_resp.error}")
    else:
        ui.good(f"GET {target.root_url} -> HTTP {main_resp.status} "
                f"({main_resp.elapsed * 1000:.0f} ms, {len(main_resp.body)} bytes)")
    progress.advance("python-core: fetched root")

    if main_resp.ok:
        findings += check_security_headers(main_resp)
        progress.advance("python-core: headers")
        findings += check_cookies(main_resp)
        findings += check_server_banner(main_resp)
    else:
        progress.advance("python-core: headers (skipped)")
        progress.advance("python-core: cookies (skipped)")

    try:
        findings += check_redirect(client, target)
    except Exception as exc:  # noqa: BLE001
        ui.warn(f"redirect check failed: {exc}")
    progress.advance("python-core: redirect")

    try:
        findings += check_directory_listing(client, target.root_url)
    except Exception as exc:  # noqa: BLE001
        ui.warn(f"directory-listing check failed: {exc}")
    progress.advance("python-core: listing")
    return findings, main_resp


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ui.print_banner()

    # ---- utility modes ----------------------------------------------------
    if args.build:
        ui.info("Building native modules (make all) ...")
        return EXIT_OK if build_all() == 0 else EXIT_ERROR

    if args.list_modules:
        ui.info("Module availability:\n")
        table = availability()
        for name, meta in table.items():
            if meta["available"]:
                state = ui._c(ui.GREEN, "READY  ")
            else:
                state = ui._c(ui.YELLOW, "SKIP   ")
            print(f"  {state} {name:<12} [{meta['group']:<7}] {meta['description']}")
            if not meta["available"]:
                print(f"           {ui._c(ui.DIM, meta['reason'])}")
        print()
        ui.info("Groups: " + ", ".join(GROUPS))
        ui.info("python-core (headers, cookies, redirect, listing) is always on.")
        return EXIT_OK

    if args.show_stats:
        rows = quick_summary(args.db)
        if not rows:
            ui.warn(f"no scans in {args.db} yet")
            return EXIT_OK
        print(f"  {'id':>4}  {'target':<38} {'score':>5} {'grade':>5} "
              f"{'findings':>8} {'crit':>4} {'high':>4}  finished")
        for (sid, tgt, score, gr, fin, cnt, crit, high) in rows:
            print(f"  {sid:>4}  {tgt[:38]:<38} {score:>5} {(gr or '-'):>5} "
                  f"{cnt or 0:>8} {crit or 0:>4} {high or 0:>4}  {fin or ''}")
        return EXIT_OK

    if not args.url:
        parser.print_help()
        ui.error("missing required option -u/--url")
        return EXIT_ERROR
    if args.threads < 1:
        ui.error("--threads must be >= 1")
        return EXIT_ERROR
    if args.timeout <= 0:
        ui.error("--timeout must be > 0")
        return EXIT_ERROR

    # ---- target -----------------------------------------------------------
    try:
        target = parse_target(args.url)
    except TargetError as exc:
        ui.error(f"invalid target: {exc}")
        return EXIT_ERROR

    if is_private_host(target.host) and not args.allow_private:
        ui.error(f"{target.host} resolves to a private/loopback address. "
                 "Re-run with --allow-private if this is your own lab environment.")
        return EXIT_ERROR

    # ---- authorisation ----------------------------------------------------
    try:
        auth_note = authorize(args, target)
    except PermissionError as exc:
        ui.error(str(exc))
        ui.warn("Scan aborted: no authorisation on record.")
        return EXIT_ERROR
    ui.good(f"Authorized: {auth_note}")

    # ---- modules ----------------------------------------------------------
    try:
        selected = resolve_modules(args.modules)
        if args.exclude:
            drop = set(resolve_modules(args.exclude))
            selected = [m for m in selected if m not in drop]
    except ValueError as exc:
        ui.error(str(exc))
        return EXIT_ERROR
    if not selected:
        ui.warn("no subprocess modules selected - running python-core checks only")

    ui.info(f"Target: {target.root_url} | threads={args.threads} "
            f"timeout={args.timeout}s rate-limit={args.rate_limit}/s")
    ui.info(f"Modules: {', '.join(selected) or '(none)'} + python-core")

    client = Client(timeout=args.timeout, rate_limit=args.rate_limit,
                    verbose=args.verbose)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    t0 = time.monotonic()

    total_steps = 5 + max(1, len(selected))
    progress = Progress(total_steps, enabled=not args.quiet)

    ctx = {
        "target": target.root_url,
        "host": target.host,
        "port": target.port,
        "scheme": target.scheme,
        "path": target.path,
        "timeout": args.timeout,
        "threads": args.threads,
        "rate_limit": args.rate_limit,
        "user_agent": client.ua,
        "verify_tls": False,
        "verbose": args.verbose,
        "sibling": {"http": target.sibling_urls[0], "https": target.sibling_urls[1]},
    }

    findings = []
    module_results = []
    interrupted = False
    try:
        # Python-native checks first (fast, always available).
        native, _ = run_native_checks(client, target, progress, args.verbose)
        findings.extend(native)

        # Then every selected subprocess module, concurrently.
        def on_result(res):
            if res.skipped:
                progress.set_message(f"{res.name}: skipped")
            elif res.ok:
                progress.set_message(f"{res.name}: {len(res.findings)} finding(s)")
            else:
                progress.set_message(f"{res.name}: failed")
            progress.advance()

        if selected:
            module_results = run_selected(selected, target, ctx,
                                          threads=args.threads,
                                          verbose=args.verbose,
                                          on_result=on_result)
            for res in module_results:
                if res.skipped:
                    ui.warn(f"module '{res.name}' skipped: {res.reason}")
                elif not res.ok:
                    ui.warn(f"module '{res.name}' failed: {res.reason}")
                elif args.verbose and res.stderr:
                    print(f"    stderr[{res.name}]: {res.stderr[:400]}")
                findings.extend(res.findings)
        progress.finish()
    except KeyboardInterrupt:
        interrupted = True
        sys.stdout.write("\n")
        ui.warn("Ctrl+C received - stopping scan and writing partial results ...")

    duration = time.monotonic() - t0

    # ---- results ----------------------------------------------------------
    findings = sort_findings(dedupe(findings))
    for f in findings:
        ui.found(f"[{f.severity}] {f.title}  ({f.url})")

    modules_json = [r.to_dict() for r in module_results]
    modules_json.insert(0, {
        "name": "python-core", "ok": True, "skipped": False,
        "reason": "", "duration": round(duration, 3),
        "finding_count": max(0, len(findings) - sum(len(r.findings) for r in module_results)),
        "finding_ids": [],
        "data": {"checks": ["headers", "cookies", "redirect", "directory-listing",
                            "server-banner"]},
    })

    meta = {
        "authorization": auth_note,
        "duration": duration,
        "started_at": started,
        "stats": client.stats,
    }

    if not args.no_db:
        info = record({
            "started_at": started,
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target": target.root_url,
            "scheme": target.scheme, "host": target.host, "port": target.port,
            "risk_score": risk_score(findings), "grade": grade(risk_score(findings)),
            "authorized_by": auth_note, "tool_version": __version__,
        }, findings, modules_json, args.db)
        meta["db"], meta["scan_id"] = info["db"], info["scan_id"]
        if info["error"]:
            ui.warn(f"database: {info['error']}")

    result = build_result(target, findings, modules_json, meta)
    result["started_at"] = started

    # Console summary (always printed, even in quiet mode).
    print()
    summary = counts(findings)
    print(f"  {ui._c(ui.BOLD, 'SUMMARY')}  target={target.root_url}")
    print(f"  findings={len(findings)}  "
          f"critical={summary.get('critical', 0)} high={summary.get('high', 0)} "
          f"medium={summary.get('medium', 0)} low={summary.get('low', 0)} "
          f"info={summary.get('info', 0)}")
    print(f"  risk score={result['risk_score']}/100 (grade {result['grade']})  "
          f"duration={duration:.1f}s  requests={client.stats['requests']}")

    if args.output:
        try:
            path = write_report(result, args.output)
            ui.good(f"report written: {path}")
        except (OSError, ValueError) as exc:
            ui.error(f"could not write report: {exc}")
    else:
        print()
        print(to_text(result, color=sys.stdout.isatty()))

    if interrupted:
        return EXIT_INTERRUPT

    # ---- --fail-on threshold (useful in CI) -------------------------------
    if args.fail_on != "none":
        threshold = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f.severity) >= threshold for f in findings):
            ui.warn(f"findings at or above '{args.fail_on}' present -> exit 2")
            return EXIT_THRESHOLD
    return EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        ui.warn("interrupted by user")
        sys.exit(EXIT_INTERRUPT)
