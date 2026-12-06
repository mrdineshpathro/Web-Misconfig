#!/usr/bin/env python3
"""Offline test suite for WebMisconfigurationScanner.

Everything here runs without touching the internet: the mock server in
tests/mock_server.py stands in for a deliberately misconfigured site.

    python3 -m unittest discover -s tests -v
    make test
"""

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from wmscore import banner as ui                              # noqa: E402
from wmscore.checks import (check_cookies, check_redirect,     # noqa: E402
                            check_security_headers, check_server_banner,
                            looks_like_directory_listing)
from wmscore.db import Store, quick_summary                     # noqa: E402
from wmscore.findings import (Finding, counts, dedupe, grade,    # noqa: E402
                              normalize, risk_score, sort_findings)
from wmscore.http_util import Client, RateLimiter, Response      # noqa: E402
from wmscore.logo import logo_svg, square_icon_svg               # noqa: E402
from wmscore.report import build_result, to_html, to_json, to_text, write_report  # noqa: E402
from wmscore.runner import SPECS, availability, resolve_modules, run_module  # noqa: E402
from wmscore.target import (TargetError, is_private_host,        # noqa: E402
                            parse_target, redact_url)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------------------
# Target parsing
# ---------------------------------------------------------------------------
class TestTarget(unittest.TestCase):
    def test_bare_host_gets_http(self):
        t = parse_target("example.com")
        self.assertEqual(t.scheme, "http")
        self.assertEqual(t.host, "example.com")
        self.assertEqual(t.root_url, "http://example.com/")

    def test_https_default_port(self):
        t = parse_target("https://example.com/login?x=1")
        self.assertEqual(t.port, 443)
        self.assertEqual(t.base_url, "https://example.com")

    def test_custom_port_kept(self):
        t = parse_target("http://10.0.0.5:8080/app")
        self.assertEqual(t.port, 8080)
        self.assertEqual(t.netloc, "10.0.0.5:8080")

    def test_bad_scheme_rejected(self):
        for bad in ("ftp://example.com", "javascript:alert(1)", "gopher://x"):
            with self.assertRaises(TargetError):
                parse_target(bad)

    def test_bad_port_rejected(self):
        with self.assertRaises(TargetError):
            parse_target("http://example.com:99999")

    def test_empty_rejected(self):
        with self.assertRaises(TargetError):
            parse_target("")

    def test_sibling_urls(self):
        t = parse_target("https://example.com")
        self.assertEqual(t.sibling_urls, ("http://example.com/", "https://example.com/"))

    def test_private_detection(self):
        for host in ("127.0.0.1", "10.1.2.3", "192.168.0.5", "localhost",
                     "169.254.1.1", "printer.local"):
            self.assertTrue(is_private_host(host), host)
        self.assertFalse(is_private_host("8.8.8.8"))

    def test_redact_credentials(self):
        self.assertEqual(redact_url("https://admin:pw@example.com/x"),
                         "https://example.com/x")


# ---------------------------------------------------------------------------
# Findings model
# ---------------------------------------------------------------------------
class TestFindings(unittest.TestCase):
    def test_normalize_tolerates_garbage(self):
        f = normalize({"title": "x", "severity": "SUPER-BAD"}, "mod", "http://h/")
        self.assertEqual(f.severity, "info")
        self.assertEqual(f.module, "mod")
        self.assertEqual(f.url, "http://h/")
        g = normalize("just a string")
        self.assertIn("just a string", g.title)

    def test_severity_ordering_and_counts(self):
        fs = [Finding("a", "A", "low"), Finding("b", "B", "critical"),
              Finding("c", "C", "high"), Finding("d", "D", "high")]
        ordered = sort_findings(fs)
        self.assertEqual([f.severity for f in ordered],
                         ["critical", "high", "high", "low"])
        c = counts(fs)
        self.assertEqual(c["high"], 2)
        self.assertEqual(c["info"], 0)

    def test_dedupe_keeps_one_per_check_and_url(self):
        a = Finding("HDR-CSP", "x", "medium", url="http://h/", module="python")
        b = Finding("HDR-CSP", "x", "medium", url="http://h/", module="timing")
        c = Finding("HDR-CSP", "x", "medium", url="http://h/other")
        self.assertEqual(len(dedupe([a, b, c])), 2)

    def test_risk_score_and_grade(self):
        self.assertEqual(risk_score([]), 0)
        self.assertEqual(grade(0), "A")
        low = risk_score([Finding("a", "a", "low")])
        crit = risk_score([Finding("b", "b", "critical")])
        self.assertLess(low, crit)
        self.assertEqual(grade(risk_score([Finding("c", "c", "critical")] * 5)), "F")

    def test_evidence_is_clipped(self):
        f = Finding("a", "t" * 5000, "low", evidence="e" * 5000)
        self.assertLessEqual(len(f.evidence), 900)
        self.assertLessEqual(len(f.title), 300)


# ---------------------------------------------------------------------------
# HTTP client + python checks against the mock site
# ---------------------------------------------------------------------------
class TestLiveChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tests", "mock_server.py"),
             "--port", str(cls.port), "--no-https"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        # wait for the listener
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.3):
                    break
            except OSError:
                time.sleep(0.1)
        cls.base = f"http://127.0.0.1:{cls.port}/"
        cls.client = Client(timeout=5, rate_limit=0)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()

    def test_get_root(self):
        r = self.client.get(self.base)
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.status, 200)
        self.assertIn("apache", r.header("server").lower())

    def test_missing_headers_detected(self):
        r = self.client.get(self.base)
        ids = {f.id for f in check_security_headers(r)}
        self.assertIn("HDR-CSP", ids)
        self.assertIn("HDR-XFO", ids)
        self.assertIn("HDR-XCTO", ids)
        self.assertIn("HDR-REFERRER", ids)

    def test_no_hsts_finding_over_plain_http(self):
        r = self.client.get(self.base)
        self.assertNotIn("HDR-HSTS", {f.id for f in check_security_headers(r)})

    def test_cookie_flags(self):
        r = self.client.get(self.base)
        ids = {f.id for f in check_cookies(r)}
        self.assertIn("COOKIE-NO-HTTPONLY", ids)
        self.assertIn("COOKIE-NO-SAMESITE", ids)

    def test_server_banner(self):
        r = self.client.get(self.base)
        ids = {f.id for f in check_server_banner(r)}
        self.assertIn("BANNER-SERVER", ids)
        self.assertIn("BANNER-X-POWERED-BY", ids)

    def test_redirect_missing(self):
        target = parse_target(self.base)
        # the mock server answers HTTP directly, port 8080 -> sibling test skipped
        # (only ports 80/443 produce a meaningful sibling), so use port 80 path:
        target.port = 80
        ids = {f.id for f in check_redirect(self.client, target)}
        self.assertIn("REDIRECT-STATE", ids)   # nothing listening on 80 here

    def test_directory_listing(self):
        r = self.client.get(self.base + "images/")
        self.assertEqual(looks_like_directory_listing(r), "Apache")
        r2 = self.client.get(self.base)      # the index page is not a listing
        self.assertEqual(looks_like_directory_listing(r2), "")

    def test_timeout_is_reported_not_raised(self):
        c = Client(timeout=0.2)
        r = c.get("http://10.255.255.1:81/")   # blackholed address
        self.assertFalse(r.ok)
        self.assertTrue(r.error)

    def test_rate_limiter(self):
        lim = RateLimiter(50)
        start = time.monotonic()
        for _ in range(3):
            lim.wait()
        self.assertGreaterEqual(time.monotonic() - start, 0.03)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
class TestReports(unittest.TestCase):
    def setUp(self):
        self.target = parse_target("https://example.com")
        self.findings = [
            Finding("HDR-CSP", "Missing Content-Security-Policy", "medium",
                    category="headers", url="https://example.com/",
                    evidence="absent", module="python-core", cwe="CWE-693", cvss=5.3),
            Finding("SECRET-AWS-ACCESS-KEY", "AWS key <script>alert(1)</script>",
                    "critical", category="javascript", url="https://example.com/a.js",
                    evidence="AKIA…", module="jscheck"),
        ]
        self.modules = [{"name": "python-core", "ok": True, "skipped": False,
                         "reason": "", "duration": 0.1, "finding_count": 1,
                         "finding_ids": [], "data": {}}]
        self.result = build_result(self.target, self.findings, self.modules,
                                   {"authorization": "test", "duration": 1.0})

    def test_result_shape(self):
        self.assertEqual(self.result["risk_score"] >= 0, True)
        self.assertEqual(len(self.result["findings"]), 2)
        self.assertEqual(self.result["findings"][0]["severity"], "critical")

    def test_json_roundtrip(self):
        data = json.loads(to_json(self.result))
        self.assertEqual(data["banner"].splitlines()[1].strip(),
                         "WEB MISCONFIGURATION SCANNER")
        self.assertEqual(data["target"]["host"], "example.com")

    def test_text_report_has_banner_and_disclaimer(self):
        text = to_text(self.result)
        self.assertIn("WEB MISCONFIGURATION SCANNER", text)
        self.assertIn("mrdineshpathro", text)
        self.assertIn("DISCLAIMER", text)
        self.assertIn("[CRIT]", text)

    def test_html_escapes_attacker_controlled_text(self):
        html = to_html(self.result)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("<svg", html)          # embedded logo
        self.assertIn("00ff9c", html.lower())  # brand colour

    def test_write_report_by_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, needle in (("r.txt", "SCAN REPORT"), ("r.json", '"risk_score"'),
                                 ("r.html", "<!DOCTYPE html>")):
                path = write_report(self.result, os.path.join(tmp, "sub", name))
                with open(path, encoding="utf-8") as fh:
                    self.assertIn(needle, fh.read())

    def test_unsupported_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_report(self.result, os.path.join(tmp, "r.pdf"))


# ---------------------------------------------------------------------------
# SQLite
# ---------------------------------------------------------------------------
class TestDatabase(unittest.TestCase):
    def test_store_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "t.db")
            store = Store(db)
            self.assertIsNone(store.error)
            sid = store.save_scan(
                {"started_at": "2026-01-01T00:00:00Z", "finished_at": None,
                 "target": "https://example.com", "scheme": "https", "host": "example.com",
                 "port": 443, "risk_score": 42, "grade": "C",
                 "authorized_by": "test", "tool_version": "1.0.0"},
                [Finding("HDR-CSP", "x", "medium", url="https://example.com/")],
                [{"name": "python-core", "ok": True, "skipped": False}])
            store.close()
            self.assertIsNotNone(sid)
            rows = quick_summary(db)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][1], "https://example.com")
            self.assertEqual(rows[0][5], 1)     # one finding

    def test_unwritable_db_is_reported_not_raised(self):
        store = Store("/proc/definitely/not/writable.db")
        self.assertIsNotNone(store.error)
        self.assertIsNone(store.save_scan({}, [], []))


# ---------------------------------------------------------------------------
# Module orchestration
# ---------------------------------------------------------------------------
class TestRunner(unittest.TestCase):
    def test_resolve_groups_and_names(self):
        self.assertIn("tlscheck", resolve_modules(["tls"]))
        self.assertIn("jscheck", resolve_modules(["js"]))
        self.assertEqual(len(resolve_modules(["all"])), len(SPECS))
        self.assertEqual(resolve_modules(None), list(SPECS))
        with self.assertRaises(ValueError):
            resolve_modules(["nope"])

    def test_availability_shape(self):
        table = availability()
        self.assertEqual(set(table), set(SPECS))
        for meta in table.values():
            self.assertIn("available", meta)

    def test_missing_runtime_is_skipped(self):
        spec = SPECS["ps"]
        target = parse_target("http://127.0.0.1:9")
        res = run_module(spec, target, {"target": target.root_url})
        if res.skipped:
            self.assertTrue(res.reason)
            self.assertEqual(res.findings, [])
        else:                      # pwsh installed: just make sure it behaved
            self.assertIsInstance(res.ok, bool)


# ---------------------------------------------------------------------------
# Banner + logo
# ---------------------------------------------------------------------------
class TestBranding(unittest.TestCase):
    def test_banner_true_and_colored(self):
        plain = ui.banner(plain=True)
        self.assertIn("Made by: mrdineshpathro", plain)
        self.assertIn("buymeacoffee.com/mrdineshpathro", plain)
        self.assertNotIn("\033[", plain)          # plain=True must stay clean
        os.environ["WMS_FORCE_COLOR"] = "1"       # simulate a TTY
        try:
            self.assertIn("\033[", ui.banner())
        finally:
            del os.environ["WMS_FORCE_COLOR"]

    def test_logo_svg(self):
        svg = logo_svg(512, 512)
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn("00FF9C", svg)
        self.assertIn("by mrdineshpathro", svg)
        icon = square_icon_svg()
        self.assertNotIn("WEB MISCONFIG", icon)   # icon has no wordmark


# ---------------------------------------------------------------------------
# CLI behaviour (subprocess: exercises argparse, auth gate, exit codes)
# ---------------------------------------------------------------------------
class TestCLI(unittest.TestCase):
    def run_cli(self, *args, stdin="", timeout=90):
        return subprocess.run([sys.executable, os.path.join(ROOT, "main.py"), *args],
                              capture_output=True, text=True, input=stdin, timeout=timeout)

    def test_banner_on_every_start(self):
        out = self.run_cli("--list-modules").stdout
        self.assertIn("WEB MISCONFIGURATION SCANNER", out)

    def test_missing_url(self):
        p = self.run_cli("--i-have-permission")
        self.assertEqual(p.returncode, 1)
        self.assertIn("missing required option", p.stderr)

    def test_invalid_url(self):
        p = self.run_cli("-u", "ftp://example.com", "--i-have-permission")
        self.assertEqual(p.returncode, 1)
        self.assertIn("Unsupported scheme", p.stderr)

    def test_private_target_needs_opt_in(self):
        p = self.run_cli("-u", "http://127.0.0.1:1", "--i-have-permission")
        self.assertEqual(p.returncode, 1)
        self.assertIn("--allow-private", p.stderr)

    def test_non_interactive_requires_flag(self):
        p = self.run_cli("-u", "http://127.0.0.1:1", "--allow-private")
        self.assertEqual(p.returncode, 1)
        self.assertIn("--i-have-permission", p.stderr)

    def test_fail_on_threshold_exit_code(self):
        port = free_port()
        proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tests", "mock_server.py"),
             "--port", str(port), "--no-https"], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, text=True)
        try:
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                        break
                except OSError:
                    time.sleep(0.1)
            p = self.run_cli("-u", f"http://127.0.0.1:{port}",
                             "--allow-private", "--i-have-permission",
                             "--no-db", "--quiet", "--fail-on", "high",
                             "--modules", "js")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_unknown_module(self):
        p = self.run_cli("-u", "http://127.0.0.1:1", "--allow-private",
                         "--i-have-permission", "--modules", "bogus")
        self.assertEqual(p.returncode, 1)
        self.assertIn("Unknown module", p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
