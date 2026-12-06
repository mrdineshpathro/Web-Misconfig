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
import json
import os
import re
import sys
import threading
import time
from typing import Dict, List, Optional

from wmscore import TOOL_NAME, __version__
from wmscore import banner as ui
from wmscore import checks_v2
from wmscore import confidence as conf_mod
from wmscore import baseline as baseline_mod
from wmscore import evidence as evidence_mod
from wmscore import formats
from wmscore import kali as kali_mod
from wmscore import profile as profile_mod
from wmscore import scope as scope_mod
from wmscore import suppress as suppress_mod
from wmscore.checks import (check_cookies, check_directory_listing,
                            check_redirect, check_security_headers,
                            check_server_banner)
from wmscore.db import DEFAULT_DB, quick_summary, record
from wmscore.findings import (SEVERITY_ORDER, counts, dedupe, grade,
                              risk_score, sort_findings)
from wmscore.http_util import Client
from wmscore.report import build_result, to_html, to_json, to_text, write_report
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
    # ---- v2 ---------------------------------------------------------------
    v2 = p.add_argument_group("v2 features")
    v2.add_argument("--profile", metavar="FILE",
                    help="scan profile (wms.yml / wms.json): modules, limits, "
                         "targets and output pattern in one file")
    v2.add_argument("--targets-file", metavar="FILE",
                    help="newline-separated target URLs (one scan per line)")
    v2.add_argument("--active", action="store_true",
                    help="enable TIER B checks (one extra request per target; "
                         "still non-destructive)")
    v2.add_argument("--authz-file", metavar="FILE",
                    help="signed authorization record; required for TIER C checks "
                         "and for any --scope entry outside the target host")
    v2.add_argument("--scope", nargs="+", metavar="URL",
                    help="additional in-scope URLs/prefixes; every request is "
                         "checked against this allow-list")
    v2.add_argument("--suppress", metavar="FILE", nargs="?", const=suppress_mod.DEFAULT_PATH,
                    help="suppression file (default .wms-suppress.yml); hidden "
                         "findings are kept in the report with a reason")
    v2.add_argument("--baseline", metavar="FILE",
                    help="previous report JSON; only new/regressed findings are "
                         "counted as current risk")
    v2.add_argument("--evidence", metavar="DIR",
                    help="write one replayable evidence bundle per finding")
    v2.add_argument("--format", dest="format", choices=["text", "json", "html", "csv",
                                                        "markdown", "sarif"],
                    help="report format override (otherwise inferred from -o)")
    v2.add_argument("--explain", action="store_true",
                    help="print why each finding has its confidence level")
    v2.add_argument("--progress", choices=["auto", "none", "plain"], default="auto",
                    help="progress display: auto (default), plain (no cursor tricks, "
                         "for logs) or none")
    v2.add_argument("--no-suppress", action="store_true",
                    help="ignore any suppression file, including --suppress")
    v2.add_argument("--list-checks", action="store_true",
                    help="print the full check catalogue (id, severity, tier) and exit")
    v2.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"),
                    help="compare two report JSON files and exit")
    kali = p.add_argument_group("Kali Linux tools (read-only, opt-in)")
    kali.add_argument("--kali", action="store_true",
                      help="cross-check with installed Kali tools (nmap, sslscan, "
                           "openssl): corroborates findings, never exploits")
    kali.add_argument("--kali-profile", choices=["quick", "standard", "deep"],
                      default="standard",
                      help="frozen argv profile (default: standard; deep adds "
                           "testssl.sh and a 1000-port nmap scan)")
    kali.add_argument("--kali-tools", nargs="+", metavar="TOOL",
                      help="run only these tools, e.g. nmap sslscan")
    kali.add_argument("--kali-timeout", type=int, default=180,
                      help="per-tool timeout in seconds (default: 180)")
    kali.add_argument("--kali-discover", action="store_true",
                      help="tier B: nmap -sn discovery; writes *proposals* to a "
                           "file for you to approve, never scans them")
    kali.add_argument("--kali-max-hosts", type=int, default=32,
                      help="cap on discovered hosts (default: 32)")
    kali.add_argument("--no-kali", action="store_true",
                      help="ignore a profile's kali setting (kill switch)")
    kali.add_argument("--list-kali", action="store_true",
                      help="show the tool registry: class, tier, install state, "
                           "exact argv, and what is refused and why")
    v2.add_argument("--init", choices=["suppress", "profile", "authz"],
                    help="write a starter suppress/profile/authorization file and exit")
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
def run_native_checks(client: Client, target, progress: Progress, verbose: bool,
                      active: bool = False, robots_text: str = ""):
    """Python-core checks: v1 packs plus the v2 header/cache/method packs.

    Returns (findings, responses) where ``responses`` maps a URL to the live
    ``Response`` object, so the evidence writer can bundle exactly what was
    seen. Nothing here sends a request body or a non-idempotent method.
    """
    findings = []
    seen: Dict[str, object] = {}
    progress.set_message("python-core")

    main_resp = client.get(target.root_url)
    if not main_resp.ok:
        ui.warn(f"primary request failed: {main_resp.error}")
    else:
        seen[main_resp.url] = main_resp
        ui.good(f"GET {target.root_url} -> HTTP {main_resp.status} "
                f"({main_resp.elapsed * 1000:.0f} ms, {len(main_resp.body)} bytes)")
    progress.advance("python-core: fetched root")

    if main_resp.ok:
        findings += check_security_headers(main_resp)
        progress.advance("python-core: headers")
        findings += check_cookies(main_resp)
        findings += check_server_banner(main_resp)
        # ---- v2 header/modern policy packs --------------------------------
        findings += checks_v2.check_modern_headers(main_resp)
        findings += checks_v2.check_cache_control(main_resp, target.path)
        findings += checks_v2.check_html_metadata(main_resp)
        findings += checks_v2.check_cookie_scope(main_resp)
        findings += checks_v2.check_content_type(main_resp)
        findings += checks_v2.check_third_party_inventory(main_resp)
        progress.advance("python-core: v2 policy (COOP/COEP/CORP, CSP, cache)")
    else:
        progress.advance("python-core: headers (skipped)")
        progress.advance("python-core: cookies (skipped)")

    try:
        findings += check_redirect(client, target)
    except Exception as exc:  # noqa: BLE001
        ui.warn(f"redirect check failed: {exc}")
    progress.advance("python-core: redirect")

    try:
        findings += checks_v2.check_redirect_chain(client, target.root_url)
        findings += checks_v2.check_error_page(client, target.root_url)
    except Exception as exc:  # noqa: BLE001
        ui.warn(f"v2 redirect/error-page checks failed: {exc}")
    progress.advance("python-core: redirect chain + error page")

    try:
        findings += check_directory_listing(client, target.root_url)
    except Exception as exc:  # noqa: BLE001
        ui.warn(f"directory-listing check failed: {exc}")
    progress.advance("python-core: listing")

    # ---- tier B (opt-in): method matrix + robots-vs-reality ---------------
    if active:
        try:
            findings += checks_v2.check_method_matrix(client, target.root_url)
            findings += checks_v2.check_robots_reality(client, target.root_url,
                                                       robots_text)
            progress.advance("python-core: tier-B (methods, robots)")
        except Exception as exc:  # noqa: BLE001
            ui.warn(f"tier-B checks failed: {exc}")
    return findings, seen



# ---------------------------------------------------------------------------
# v2 helpers: starter files, extra formats, batch runs
# ---------------------------------------------------------------------------
def _write_starter(kind: str) -> int:
    """`--init suppress|profile|authz` writes a documented starter file."""
    starters = {
        "suppress": (suppress_mod.DEFAULT_PATH, suppress_mod.template()),
        "profile": ("wms.yml", profile_mod.skeleton()),
        "authz": ("authorization.txt", scope_mod.authz_template()),
    }
    path, content = starters[kind]
    if os.path.exists(path):
        ui.warn(f"{path} already exists - not overwriting")
        return EXIT_ERROR
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
    except OSError as exc:
        ui.error(f"cannot write {path}: {exc}")
        return EXIT_ERROR
    ui.good(f"wrote {path}")
    ui.info("edit it, then re-run the scanner")
    return EXIT_OK


FORMAT_EXT = {".json": "json", ".html": "html", ".htm": "html", ".txt": "text",
              ".csv": "csv", ".md": "markdown", ".markdown": "markdown",
              ".sarif": "sarif"}


def _infer_format(path: str, override: Optional[str]) -> str:
    if override:
        return override
    ext = os.path.splitext(path)[1].lower()
    return FORMAT_EXT.get(ext, "html")


def _render_format(result: dict, fmt: str) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "csv":
        return formats.to_csv(result)
    if fmt == "markdown":
        return formats.to_markdown(result)
    if fmt == "sarif":
        return formats.to_sarif(result)
    if fmt == "html":
        return to_html(result)
    return to_text(result, color=False)


def _write_any_format(result: dict, path: str, override: Optional[str]) -> str:
    """Write the report in the format implied by the extension or --format."""
    fmt = _infer_format(path, override)
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    payload = _render_format(result, fmt)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(payload)
    return path


def _run_batch(args, planned: List[dict]) -> int:
    """Scan several targets sequentially (one report each).

    Deliberately sequential: fleet-wide scanning at full concurrency is what
    gets scanners blocked. ``--threads`` still applies *inside* each target.
    """
    ui.info(f"Batch mode: {len(planned)} target(s), one report per target")
    if not args.i_have_permission:
        ui.warn("batch mode runs an interactive authorization prompt per target")
    exit_code = EXIT_OK
    index: List[dict] = []
    for position, item in enumerate(planned, 1):
        settings = item.get("settings") or {}
        ui.info(f"--- [{position}/{len(planned)}] {item['url']}")
        argv = ["-u", item["url"]]
        if args.i_have_permission:
            argv.append("--i-have-permission")
        for flag, key in (("--modules", "modules"), ("--exclude", "exclude")):
            value = settings.get(key)
            if value:
                argv.append(flag)
                argv.extend(value if isinstance(value, list) else [str(value)])
        for flag, key in (("--threads", "threads"), ("--timeout", "timeout"),
                          ("--rate-limit", "rate_limit")):
            if settings.get(key) is not None:
                argv.extend([flag, str(settings[key])])
        if settings.get("fail_on"):
            argv.extend(["--fail-on", str(settings["fail_on"])])
        if settings.get("allow_private") or args.allow_private:
            argv.append("--allow-private")
        if args.active:
            argv.append("--active")
        if args.evidence:
            argv.extend(["--evidence", os.path.join(args.evidence,
                                                    _slug(item["url"]))])
        if args.suppress:
            argv.extend(["--suppress", args.suppress])
        if args.authz_file:
            argv.extend(["--authz-file", args.authz_file])
        if args.no_db or settings.get("no_db"):
            argv.append("--no-db")
        argv.extend(["--progress", "plain"])

        template = settings.get("output") or args.output
        if template:
            host = target_host(item["url"])
            out = (template.replace("{host}", host)
                           .replace("{date}", time.strftime("%Y-%m-%d"))
                           .replace("{time}", time.strftime("%H%M%S")))
            if len(planned) > 1 and "{host}" not in template:
                stem, ext = os.path.splitext(out)
                out = f"{stem}-{host}{ext or '.html'}"
            argv.extend(["-o", out])
        code = main(argv)
        index.append({"url": item["url"], "exit": code,
                      "report": out if template else None})
        exit_code = max(exit_code, code)
    print()
    ui.good(f"Batch complete: {len(planned)} target(s)")
    for row in index:
        state = "ok" if row["exit"] == 0 else ("findings" if row["exit"] == 2 else "error")
        print(f"   [{state}] {row['url']}")
    if args.output and "{host}" in (args.output or ""):
        summary_path = args.output.replace("{host}", "fleet").replace("{date}", time.strftime("%Y-%m-%d"))
        stem, ext = os.path.splitext(summary_path)
        if ext in ("", ".html", ".json"):
            try:
                with open(f"{stem}-index.json", "w", encoding="utf-8") as fh:
                    json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                             time.gmtime()),
                               "tool": TOOL_NAME, "version": __version__,
                               "targets": index}, fh, indent=2)
                ui.info(f"fleet index: {stem}-index.json")
            except OSError as exc:
                ui.warn(f"cannot write fleet index: {exc}")
    return exit_code


def _print_catalogue() -> int:
    """Print rules/catalogue.json as an aligned table (no dependencies)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "rules", "catalogue.json")
    try:
        with open(path, encoding="utf-8") as fh:
            catalogue = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        ui.error(f"cannot read {path}: {exc}")
        return EXIT_ERROR
    checks = catalogue.get("checks") or []
    print(f"  {'TIER':<4} {'SEVERITY':<8} {'CATEGORY':<12} {'ID':<32} MODULE")
    print(f"  {'-' * 4} {'-' * 8} {'-' * 12} {'-' * 32} {'-' * 12}")
    for check in checks:
        print(f"  {check['tier']:<4} {check['severity']:<8} {check['category']:<12} "
              f"{check['id']:<32} {check['module']}")
    counts = catalogue.get("counts", {})
    print()
    ui.info(f"{counts.get('total', len(checks))} checks: "
            f"tier A={counts.get('tier_a')} B={counts.get('tier_b')} "
            f"C={counts.get('tier_c')}")
    return EXIT_OK


def _print_kali_registry() -> int:
    """--list-kali: the auditable surface of third-party tool execution."""
    registry = kali_mod.available()
    print(f"  {'CLASS':<24} {'TIER':<5} {'STATE':<9} {'TOOL':<15} WHAT IT ADDS")
    print(f"  {'-' * 24} {'-' * 5} {'-' * 9} {'-' * 15} {'-' * 40}")
    for name, entry in registry.items():
        state = "installed" if entry["installed"] else "missing"
        label = f"{entry['class']} {entry['class_label']}"
        if entry["executable"]:
            print(f"  {label:<24} {entry['tier']:<5} {state:<9} {name:<15} "
                  f"{', '.join(entry['produces'][:2]) or '-'}")
            if entry["installed"] and entry["version"]:
                print(f"  {'':<24} {'':<5} {'':<9} {'':<15} "
                      f"{entry['version'][:70]}")
            for profile, argv in entry["argv"].items():
                print(f"  {'':<24} {'':<5} {'':<9} {profile:<15} "
                      f"{' '.join(argv)[:90]}")
            if not entry["installed"]:
                print(f"  {'':<24} {'':<5} {'':<9} {'':<15} "
                      f"install: apt install {entry['package']}")
        else:
            print(f"  {label:<24} {'-':<5} {'REFUSED':<9} {name:<15} "
                  f"{entry['reason'][:70]}")
    runnable = [n for n, e in registry.items() if e["executable"]]
    print()
    ui.info(f"{len(runnable)} tools can run; "
            f"{len(registry) - len(runnable)} are refused by policy")
    ui.info("profiles: " + " · ".join(
        f"{name}={','.join(tools)}" for name, tools in kali_mod.policy.PROFILES.items()))
    ui.warn("offensive tools (sqlmap, hydra, metasploit…) are in the registry "
            "only so their refusal is explicit")
    return EXIT_OK


def _print_diff(old_path: str, new_path: str, fmt: str = "text") -> int:
    from wmscore import diff as diff_mod
    try:
        with open(old_path, encoding="utf-8") as fh:
            old = json.load(fh)
        with open(new_path, encoding="utf-8") as fh:
            new = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        ui.error(f"cannot read reports: {exc}")
        return EXIT_ERROR
    delta = diff_mod.compare(old, new)
    if fmt in ("markdown", "md"):
        print(diff_mod.to_markdown(delta))
    elif fmt == "json":
        print(json.dumps({k: v for k, v in delta.items()
                          if k not in ("fixed", "added", "regressed", "improved")},
                         indent=2))
    else:
        print(diff_mod.to_text(delta))
    return EXIT_THRESHOLD if delta["regressed"] or delta["added"] else EXIT_OK


def _slug(url: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]+", "_", url.split("://", 1)[-1]).strip("_")[:60]


def target_host(url: str) -> str:
    try:
        return parse_target(url).host
    except TargetError:
        return _slug(url)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # Keep machine-readable output clean: with --format json/sarif/csv on stdout
    # the banner goes to stderr so `main.py ... | jq` works.
    machine_out = bool((args.format in ("json", "sarif", "csv", "markdown")
                        and not args.output)
                       or args.list_checks or args.diff or args.list_kali)
    real_stdout = sys.stdout
    ui.print_banner(sys.stderr if machine_out else sys.stdout)
    if machine_out:
        # Everything human-readable (findings, summary, warnings) goes to stderr
        # so stdout carries exactly one machine-readable document.
        sys.stdout = sys.stderr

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

    if args.init:
        return _write_starter(args.init)

    if args.list_checks:
        sys.stdout = real_stdout          # this *is* the requested output
        return _print_catalogue()

    if args.list_kali:
        sys.stdout = real_stdout
        return _print_kali_registry()

    if args.diff:
        sys.stdout = real_stdout
        return _print_diff(args.diff[0], args.diff[1])

    # ---- v2: profile / targets-file expansion ----------------------------
    planned: List[dict] = []
    if args.profile:
        try:
            prof = profile_mod.load(args.profile)
        except profile_mod.ProfileError as exc:
            ui.error(f"profile: {exc}")
            return EXIT_ERROR
        ui.info(f"Profile '{prof.name}' ({prof.source}): {len(prof.targets)} target(s)")
        for spec in prof.targets:
            planned.append({"url": spec.url, "settings": prof.for_target(spec)})

    if args.targets_file:
        try:
            with open(args.targets_file, encoding="utf-8") as fh:
                listed = [ln.strip() for ln in fh
                          if ln.strip() and not ln.lstrip().startswith("#")]
        except OSError as exc:
            ui.error(f"cannot read targets file: {exc}")
            return EXIT_ERROR
        if not listed:
            ui.error(f"{args.targets_file}: no targets found")
            return EXIT_ERROR
        for url in listed:
            planned.append({"url": url, "settings": {}})

    if not args.url and not planned:
        parser.print_help()
        ui.error("missing required option -u/--url (or --profile / --targets-file)")
        return EXIT_ERROR

    if planned and not args.url:
        return _run_batch(args, planned)
    if planned and args.url:
        ui.warn(f"ignoring {len(planned)} target(s) from --profile/--targets-file "
                f"because -u was also given")
        planned = []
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

    # ---- v2: scope allow-list --------------------------------------------
    scan_scope = None
    try:
        scan_scope = scope_mod.Scope.from_target(target, args.scope)
        if args.authz_file:
            authz = scope_mod.load_authz(args.authz_file)
            scan_scope = authz if not args.scope else scan_scope
            for entry in authz.entries:
                if entry not in scan_scope.entries:
                    scan_scope.entries.append(entry)
            scan_scope.engagement = authz.engagement
            scan_scope.authorised_by = authz.authorised_by
            scan_scope.valid_until = authz.valid_until
            ui.good(f"Authorization file: {authz.engagement or args.authz_file} "
                    f"by {authz.authorised_by}"
                    + (f", valid until {authz.valid_until}" if authz.valid_until else ""))
        elif args.scope:
            ui.warn("extra --scope entries without --authz-file: they only widen "
                    "this run, they are not proof of authorization")
    except scope_mod.ScopeError as exc:
        ui.error(f"scope: {exc}")
        return EXIT_ERROR
    ui.info(f"Scope: {len(scan_scope.entries)} entr(y/ies) - "
            f"{scan_scope.entries[0]}" + (" (+more)" if len(scan_scope.entries) > 1 else ""))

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
    progress = Progress(total_steps,
                        enabled=not args.quiet and args.progress != "none")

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
    live_responses: Dict[str, object] = {}
    robots_text = ""
    kali_report = None
    interrupted = False
    try:
        # Python-native checks first (fast, always available).
        native, live_responses = run_native_checks(
            client, target, progress, args.verbose,
            active=bool(args.active), robots_text=robots_text)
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
        # ---- Kali cross-check (opt-in, tier-gated, read-only) ------------
        kali_enabled = (args.kali or args.kali_discover) and not args.no_kali
        if kali_enabled:
            progress.set_message("kali: cross-checking")
            try:
                kali_report, kali_docs = kali_mod.execute(
                    target, profile=args.kali_profile,
                    discovery=bool(args.kali_discover),
                    only=args.kali_tools, timeout=args.kali_timeout,
                    raw_dir=os.path.join(args.evidence, "kali") if args.evidence else None,
                    verbose=args.verbose,
                    scope_check=(lambda url: scan_scope.check(url).allowed),
                )
                ports = []
                for res in module_results:
                    if res.name == "portcheck":
                        for entry in (res.data or {}).get("ports", []) or []:
                            if isinstance(entry, dict) and entry.get("open"):
                                ports.append(int(entry.get("port", 0) or 0))
                            elif isinstance(entry, int):
                                ports.append(entry)
                kali_report, kali_new = kali_mod.merge(kali_report, kali_docs,
                                                       target, findings, ports)
                findings.extend(kali_new)
                if kali_report.run:
                    ui.good(kali_report.summary_line())
                for note in kali_report.notes:
                    ui.info(f"kali: {note}")
                for disagreement in kali_report.disagreements:
                    ui.warn(f"kali disagreement: {disagreement['detail']}")
                for error in kali_report.errors:
                    ui.warn(f"kali: {error}")
                for entry in kali_report.skipped:
                    ui.warn(f"kali: {entry['tool']} not used - {entry['reason']}")
                if args.kali_discover and kali_report.discovered:
                    path = kali_mod.write_discovery(
                        kali_report, os.path.join(os.getcwd(), "kali-discovered.txt"))
                    if path:
                        ui.good(f"{len(kali_report.discovered)} host(s) proposed "
                                f"(NOT scanned) -> {path}")
                        ui.warn("review that file, then pass it to --targets-file")
            except Exception as exc:  # noqa: BLE001 - never let kali kill a scan
                ui.warn(f"kali integration failed: {type(exc).__name__}: {exc}")
        elif args.no_kali:
            ui.info("kali integration disabled by --no-kali")
        progress.finish()
    except KeyboardInterrupt:
        interrupted = True
        sys.stdout.write("\n")
        ui.warn("Ctrl+C received - stopping scan and writing partial results ...")

    duration = time.monotonic() - t0

    # ---- results ----------------------------------------------------------
    findings = sort_findings(dedupe(findings))

    # v2: robots.txt body (used by the tier-B reality check when --active runs
    # before the perl module) is taken from the module payload when present.
    for mod in module_results:
        data = getattr(mod, "data", None) or {}
        if mod.name == "robots" and isinstance(data, dict) and data.get("robots_txt"):
            robots_text = str(data["robots_txt"])[:20000]

    # ---- v2: environment fingerprint + confidence ------------------------
    edge = conf_mod.fingerprint(live_responses[target.root_url].headers
                               if target.root_url in live_responses else {})
    degree = conf_mod.corroboration_degree(
        findings, kali_active=bool(kali_report and kali_report.enabled
                                  and (kali_report.created or kali_report.corroborated)))
    disclaimer = conf_mod.disclosure(degree)
    conf_mod.upgrade_from_corroboration(findings, [m.name for m in module_results])
    conf_mod.assign(findings, edge=edge)
    if edge.get("behind_proxy"):
        ui.warn(f"edge/proxy detected ({', '.join(edge['detected'][:3])}): header "
                f"findings downgraded to tentative")

    # ---- v2: baseline diff ----------------------------------------------
    baseline_info = None
    base = baseline_mod.load(args.baseline) if args.baseline else None
    if base is not None:
        if base.warnings:
            for warning in base.warnings:
                ui.warn(f"baseline: {warning}")
        new_only, baseline_info = baseline_mod.compare(findings, base)
        if base:
            ui.good(f"Baseline: {baseline_info['new']} new, {baseline_info['known']} known, "
                    f"{baseline_info['fixed']} fixed, {baseline_info['escalated']} escalated")
            # Every finding stays in the report; ``new_finding`` marks the delta
            # so the report can show "18 known, 2 new" instead of a flat list.

    # ---- v2: suppression ------------------------------------------------
    suppression_info = None
    if not args.no_suppress:
        supp = suppress_mod.load(args.suppress or suppress_mod.DEFAULT_PATH)
        for warning in supp.warnings:
            ui.warn(f"suppression: {warning}")
        if supp.rules or supp.source:
            findings, hidden = suppress_mod.apply(findings, supp)
            suppression_info = supp.summary()
            if hidden:
                ui.warn(f"{hidden} finding(s) suppressed by policy "
                        f"({suppression_info['active']} active rule(s))")
            if hidden and args.verbose:
                for f in findings:
                    if f.suppressed and args.verbose:
                        ui.info(f"  suppressed: {f.id} - {f.suppression_reason}")

    for f in findings:
        if f.suppressed:
            ui.info(f"[suppressed] {f.id} {f.title}")
        else:
            ui.found(f"[{f.severity}/{f.confidence}] {f.title}  ({f.url})")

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
        "scope": scan_scope.summary() if scan_scope else None,
        "suppression": suppression_info,
        "baseline": baseline_info,
        "edge": edge,
        "profile": (profile_mod.load(args.profile).summary() if args.profile else None),
        "evidence_dir": args.evidence,
        "kali": kali_report.to_dict() if kali_report else None,
        "corroboration": degree,
        "disclaimer": disclaimer,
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

    # ---- v2: evidence bundles -------------------------------------------
    if args.evidence:
        writer = evidence_mod.EvidenceWriter(args.evidence)
        for f in findings:
            if f.suppressed:
                continue
            resp = live_responses.get(f.url)
            bundle = (evidence_mod.from_response(f, resp)
                      if resp is not None
                      else {"schema": evidence_mod.SCHEMA,
                            "finding": {"id": f.id, "title": f.title,
                                        "severity": f.severity,
                                        "confidence": f.confidence,
                                        "tier": f.tier, "module": f.module,
                                        "url": f.url},
                            "request": {"method": "GET", "url": f.url,
                                        "headers": {}},
                            "response": {"status": None, "headers": {},
                                         "body_excerpt": "",
                                         "body_bytes": 0},
                            "assertion": f.evidence,
                            "replay": evidence_mod.curl_command(f.url)})
            writer.add(f, bundle)
        writer.close(meta={"target": target.root_url, "tool_version": __version__})
        for err in writer.errors:
            ui.warn(f"evidence: {err}")
        if writer.written:
            ui.good(f"{writer.written} evidence bundle(s) -> {args.evidence}"
                    f" (+ index.json, replay with evidence.replay_assertion)")
            # re-serialise the report so findings carry evidence_id
            result = build_result(target, findings, modules_json, meta)
            result["started_at"] = started

    # ---- v2: --explain ---------------------------------------------------
    if args.explain and findings:
        print()
        print(f"  {ui._c(ui.BOLD, 'CONFIDENCE EXPLANATION')}")
        for f in findings:
            marker = " (suppressed)" if f.suppressed else ""
            print(f"  - {f.id} [{f.confidence}]{marker}")
            print(f"      {f.hint or 'verified directly from the response'}")

    # Console summary (always printed, even in quiet mode).
    print()
    summary = counts(findings)
    print(f"  {ui._c(ui.BOLD, 'SUMMARY')}  target={target.root_url}")
    print(f"  findings={len(findings)}  "
          f"critical={summary.get('critical', 0)} high={summary.get('high', 0)} "
          f"medium={summary.get('medium', 0)} low={summary.get('low', 0)} "
          f"info={summary.get('info', 0)}")
    conf = result.get("confidence_summary") or {}
    print(f"  risk score={result['risk_score']}/100 (grade {result['grade']})  "
          f"duration={duration:.1f}s  requests={client.stats['requests']}")
    if kali_report and kali_report.enabled:
        print(f"  {kali_report.summary_line()}")
    print(f"  confidence: certain={conf.get('certain', 0)} firm={conf.get('firm', 0)} "
          f"tentative={conf.get('tentative', 0)}"
          + (f"  suppressed={sum(1 for f in findings if f.suppressed)}"
             if any(f.suppressed for f in findings) else ""))

    if args.output:
        try:
            path = _write_any_format(result, args.output, args.format)
            ui.good(f"report written: {path}")
        except (OSError, ValueError) as exc:
            ui.error(f"could not write report: {exc}")
    elif args.format and args.format != "text":
        # --format without -o: render to stdout (CI-friendly)
        print(_render_format(result, args.format), file=real_stdout)
    else:
        print()
        print(to_text(result, color=sys.stdout.isatty()))

    if interrupted:
        return EXIT_INTERRUPT

    # ---- --fail-on threshold (useful in CI) -------------------------------
    if args.fail_on != "none":
        threshold = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f.severity) >= threshold
               for f in findings if not f.suppressed):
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
