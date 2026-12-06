#!/usr/bin/env python3
"""Tests for the Kali integration (no Kali tool and no network required).

Strategy
--------
* **Parsers** are tested against committed fixtures in ``tests/fixtures/kali/``
  (real-world shapes captured from nmap 7.94, sslscan 2.1, testssl 3.2,
  whatweb 0.5, openssl 3.0). No tool executes.
* **exec.py** is tested with fake binaries written into a temp dir, so the
  timeout/flood/exit-code paths are exercised for real.
* **policy.py** is tested as a table: class 1/2 runnable, class 3/4/5 refused,
  and the refusal cannot be bypassed by any public entry point.
* **reconcile.py** is tested as pure functions - corroborate, create, enrich,
  disagree.

The suite also greps the package for ``shell=True``: the safety claim is
enforced, not documented.
"""

import json
import os
import stat
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from wmscore import confidence  # noqa: E402
from wmscore.findings import Finding  # noqa: E402
from wmscore.kali import kali_exec, parsers, policy, reconcile  # noqa: E402
from wmscore.kali import execute, merge, plan, write_discovery, KaliReport  # noqa: E402
from wmscore.target import parse_target  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures", "kali")


def fixture(name: str) -> str:
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return fh.read()


def make_finding(fid="PORT-OPEN", url="https://demo.corp.example/", severity="medium",
                 evidence_text="port 3306/tcp open", module="portcheck",
                 confidence_level="firm"):
    return Finding(id=fid, title=f"title {fid}", severity=severity,
                   category="exposure", url=url, evidence=evidence_text,
                   remediation="restrict it", reference="", module=module,
                   cwe="CWE-1327", cvss=5.3, confidence=confidence_level)


# ---------------------------------------------------------------------------
# policy
# ---------------------------------------------------------------------------
class TestPolicy(unittest.TestCase):
    def test_only_class_1_and_2_are_executable(self):
        for name, tool in policy.TOOLS.items():
            if tool.klass in (1, 2):
                self.assertTrue(tool.executable, name)
                self.assertTrue(tool.argv, f"{name} has no frozen argv")
                self.assertIn(tool.tier, ("A", "B"), name)
            else:
                self.assertFalse(tool.executable, f"{name} must not be executable")
                self.assertEqual(tool.argv, {}, f"{name} must not define argv")
                self.assertTrue(tool.reason, f"{name} needs a refusal reason")

    def test_offensive_tools_are_refused(self):
        for name in ("sqlmap", "hydra", "metasploit", "wpscan",
                     "responder", "aircrack-ng"):
            with self.assertRaises(policy.RefusedTool, msg=name):
                policy.require_executable(name)

    def test_manual_verifiers_are_not_executable(self):
        for name in ("nikto", "nuclei", "gobuster", "ffuf"):
            self.assertFalse(policy.TOOLS[name].executable, name)
            with self.assertRaises(policy.RefusedTool):
                policy.require_executable(name)

    def test_unknown_tool_is_refused(self):
        with self.assertRaises(policy.RefusedTool):
            policy.require_executable("definitely-not-a-tool")

    def test_argv_is_gentle(self):
        """No -T4/-T5, no UDP, no NSE negative categories, ever."""
        for tool in policy.TOOLS.values():
            for profile, argv in tool.argv.items():
                joined = " ".join(argv)
                for banned in ("-T4", "-T5", "-sU", "--script vuln",
                               "--script=vuln", "--script exploit", "-sS"):
                    self.assertNotIn(banned, joined,
                                     f"{tool.name}/{profile} contains {banned}")

    def test_argv_has_no_shell_metacharacters(self):
        for tool in policy.TOOLS.values():
            for argv in tool.argv.values():
                for token in argv:
                    for bad in (";", "|", "&&", "$(", "`", ">"):
                        self.assertNotIn(bad, token,
                                         f"{tool.name} argv token {token!r}")

    def test_profiles_are_consistent(self):
        for profile, names in policy.PROFILES.items():
            for name in names:
                self.assertIn(profile, policy.TOOLS[name].argv,
                              f"{name} is in profile {profile} but has no argv for it")

    def test_profile_tools_discovery_is_additive(self):
        base = policy.profile_tools("standard")
        with_discovery = policy.profile_tools("standard", discovery=True)
        self.assertEqual(base, [n for n in with_discovery if n not in
                                policy.DISCOVERY_TOOLS])

    def test_unknown_profile_rejected(self):
        with self.assertRaises(ValueError):
            policy.profile_tools("nuclear")

    def test_no_shell_true_anywhere(self):
        """The safety claim, enforced by reading the source."""
        package = os.path.join(ROOT, "wmscore", "kali")
        for name in os.listdir(package):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(package, name), encoding="utf-8") as fh:
                source = fh.read()
            self.assertNotIn("shell=True", source, f"{name} uses shell=True")
            self.assertNotIn("os.system(", source, f"{name} uses os.system")

    def test_describe_includes_refusal_reason(self):
        entry = policy.describe("sqlmap")
        self.assertFalse(entry["executable"])
        self.assertIn("exploitation", entry["reason"])


# ---------------------------------------------------------------------------
# parsers
# ---------------------------------------------------------------------------
class TestNmapParser(unittest.TestCase):
    def test_ports_and_services(self):
        doc = parsers.nmap_xml(fixture("nmap-standard.xml"))
        self.assertEqual(doc["error"], "")
        self.assertEqual(len(doc["hosts"]), 1)
        ports = {p["port"]: p for p in doc["hosts"][0]["ports"]}
        self.assertEqual(ports[443]["state"], "open")
        self.assertEqual(ports[443]["product"], "Apache httpd")
        self.assertEqual(ports[443]["version"], "2.4.49")
        self.assertEqual(ports[8080]["state"], "closed")
        self.assertEqual(doc["version"], "7.94")

    def test_ping_sweep_hosts(self):
        doc = parsers.nmap_xml(fixture("nmap-ping.xml"))
        self.assertEqual(len(doc["hosts"]), 2)          # down host excluded
        addresses = [h["addresses"][0]["addr"] for h in doc["hosts"]]
        self.assertEqual(addresses, ["203.0.113.10", "203.0.113.11"])

    def test_garbage_is_an_error_not_an_exception(self):
        doc = parsers.nmap_xml(fixture("garbage.txt"))
        self.assertTrue(doc["error"])
        self.assertEqual(doc["hosts"], [])

    def test_truncated_xml(self):
        doc = parsers.nmap_xml("<nmaprun><host>")
        self.assertTrue(doc["error"])


class TestSslscanParser(unittest.TestCase):
    def test_weak_protocols(self):
        doc = parsers.sslscan_xml(fixture("sslscan.xml"))
        self.assertEqual(parsers.weak_protocols(doc), ["TLSv1.0", "TLSv1.1"])

    def test_weak_ciphers(self):
        doc = parsers.sslscan_xml(fixture("sslscan.xml"))
        ciphers = parsers.weak_ciphers(doc)
        self.assertIn("RC4-SHA", ciphers)
        self.assertIn("DES-CBC3-SHA", ciphers)
        self.assertNotIn("ECDHE-RSA-AES256-GCM-SHA384", ciphers)

    def test_certificate_facts(self):
        doc = parsers.sslscan_xml(fixture("sslscan.xml"))
        cert = doc["hosts"][0]["certificates"][0]
        self.assertEqual(cert["self_signed"], "true")
        self.assertEqual(cert["signature_algorithm"], "sha256WithRSAEncryption")

    def test_garbage(self):
        self.assertTrue(parsers.sslscan_xml("nope")["error"])


class TestTestsslParser(unittest.TestCase):
    def test_grade_and_problems(self):
        doc = parsers.testssl_json(fixture("testssl.json"))
        self.assertEqual(doc["grade"], "B")
        problems = parsers.testssl_problems(doc)
        ids = [p["id"] for p in problems]
        self.assertIn("tls1_0", ids)
        self.assertNotIn("protocols", ids)          # INFO lines are filtered
        self.assertNotIn("overall_grade", ids)

    def test_garbage(self):
        self.assertTrue(parsers.testssl_json("{not json")["error"])


class TestWhatwebParser(unittest.TestCase):
    def test_plugins(self):
        doc = parsers.whatweb_json(fixture("whatweb.json"))
        plugins = doc["targets"][0]["plugins"]
        self.assertIn("2.4.49", plugins["Apache"])
        self.assertIn("5.3", plugins["WordPress"])

    def test_banner_lines_are_tolerated(self):
        text = "WhatWeb says hello\n" + fixture("whatweb.json")
        doc = parsers.whatweb_json(text)
        self.assertEqual(len(doc["targets"]), 1)

    def test_garbage(self):
        self.assertTrue(parsers.whatweb_json("nothing here")["error"])


class TestOpensslParser(unittest.TestCase):
    def test_protocol_and_cipher(self):
        doc = parsers.openssl_txt(fixture("openssl-brief.txt"))
        self.assertEqual(doc["protocol"], "TLSv1")
        self.assertEqual(doc["cipher"], "ECDHE-RSA-AES256-SHA")
        self.assertEqual(parsers.openssl_weak_protocol(doc), "TLSv1")

    def test_modern_protocol_is_not_weak(self):
        doc = {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}
        self.assertIsNone(parsers.openssl_weak_protocol(doc))

    def test_garbage(self):
        self.assertTrue(parsers.openssl_txt("random bytes")["error"])


class TestParserDispatch(unittest.TestCase):
    def test_unknown_parser(self):
        self.assertIn("unknown parser", parsers.parse("nope", "x")["error"])

    def test_dispatch_table_covers_policy(self):
        for tool in policy.TOOLS.values():
            if tool.executable:
                self.assertIn(tool.parser, parsers.PARSERS, tool.name)


# ---------------------------------------------------------------------------
# exec
# ---------------------------------------------------------------------------
class TestExec(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.target = parse_target("https://demo.corp.example/")

    def tearDown(self):
        self._tmp.cleanup()

    def _fake(self, name: str, body: str) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n" + body + "\n")
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
        return path

    def test_missing_tool_skips_with_apt_hint(self):
        run = kali_exec.run("sslscan", "standard", self.target,
                            timeout=5) if not kali_exec.is_installed("sslscan") else None
        if run is None:
            self.skipTest("sslscan is installed in this environment")
        self.assertTrue(run.skipped)
        self.assertIn("apt install lscan".replace("lscan", "sslscan"), run.reason)

    def test_refused_tool_never_runs(self):
        run = kali_exec.run("sqlmap", "standard", self.target, timeout=5)
        self.assertTrue(run.skipped)
        self.assertIn("class 4", run.reason)
        self.assertEqual(run.argv, [])

    def test_hanging_tool_times_out(self):
        path = self._fake("slowtool", "sleep 30")
        original = kali_exec.tool_path
        kali_exec.tool_path = lambda name: path if name == "openssl" else original(name)
        try:
            run = kali_exec.run("openssl", "standard", self.target, timeout=5)
        finally:
            kali_exec.tool_path = original
        self.assertEqual(run.returncode, 124)
        self.assertIn("timeout", run.reason)
        self.assertFalse(run.ok)

    def test_flooding_tool_is_capped(self):
        path = self._fake("flood", "yes 'xxxxxxxxxxxxxxxx'")
        original = kali_exec.tool_path
        kali_exec.tool_path = lambda name: path if name == "openssl" else original(name)
        try:
            run = kali_exec.run("openssl", "standard", self.target, timeout=10)
        finally:
            kali_exec.tool_path = original
        self.assertTrue(run.truncated or len(run.output) <= kali_exec.MAX_OUTPUT)

    def test_nonzero_exit_is_reported_not_raised(self):
        path = self._fake("failing", "echo 'boom' >&2; exit 3")
        original = kali_exec.tool_path
        kali_exec.tool_path = lambda name: path if name == "openssl" else original(name)
        try:
            run = kali_exec.run("openssl", "standard", self.target, timeout=10)
        finally:
            kali_exec.tool_path = original
        self.assertEqual(run.returncode, 3)
        self.assertIn("boom", run.stderr)

    def test_argv_rendering(self):
        argv = kali_exec.build_argv("nmap", "standard", self.target)
        joined = " ".join(argv)
        self.assertIn("demo.corp.example", joined)
        self.assertIn("-oX", argv)
        self.assertNotIn("{target}", joined)
        self.assertTrue(all("{" not in token for token in argv))

    def test_argv_never_leaks_url_credentials(self):
        target = parse_target("https://user:pass@demo.corp.example/")
        argv = kali_exec.build_argv("nmap", "quick", target)
        joined = " ".join(argv)
        self.assertNotIn("pass", joined)
        self.assertNotIn("user", joined)

    def test_profile_must_exist_for_tool(self):
        with self.assertRaises(policy.RefusedTool):
            kali_exec.build_argv("testssl.sh", "quick", self.target)

    def test_env_is_scrubbed(self):
        env = kali_exec._clean_env()
        for leaked in ("AWS_SECRET_ACCESS_KEY", "HTTPS_PROXY", "LD_PRELOAD",
                       "GITHUB_TOKEN"):
            self.assertNotIn(leaked, env)
        self.assertIn("PATH", env)
        self.assertEqual(env["TERM"], "dumb")

    def test_raw_output_is_retained(self):
        path = self._fake("echoer", "cat '%s'" % os.path.join(FIXTURES, "openssl-brief.txt"))
        original = kali_exec.tool_path
        kali_exec.tool_path = lambda name: path if name == "openssl" else original(name)
        try:
            run = kali_exec.run("openssl", "standard", self.target, timeout=10,
                                raw_dir=os.path.join(self.tmp, "raw"))
        finally:
            kali_exec.tool_path = original
        self.assertTrue(run.ok)
        self.assertTrue(os.path.isfile(run.raw_path))
        with open(run.raw_path, encoding="utf-8") as fh:
            self.assertIn("Protocol version", fh.read())


# ---------------------------------------------------------------------------
# reconcile
# ---------------------------------------------------------------------------
class TestReconcileNmap(unittest.TestCase):
    def setUp(self):
        self.target = parse_target("https://demo.corp.example/")
        self.doc = parsers.nmap_xml(fixture("nmap-standard.xml"))

    def test_corroborates_existing_port_finding(self):
        existing = make_finding("PORT-OPEN", evidence_text="port 3306/tcp appears open")
        outcome = reconcile.reconcile_nmap(self.doc, self.target, [existing])
        self.assertEqual(existing.confidence, "certain")
        self.assertIn("[confirmed by nmap", existing.evidence)
        self.assertTrue(any("PORT-OPEN confirmed by nmap" in c
                            for c in outcome.corroborated))

    def test_creates_finding_from_fixed_table(self):
        outcome = reconcile.reconcile_nmap(self.doc, self.target, [])
        ids = [f.id for f in outcome.findings]
        self.assertIn("KALI-PORT-ADDITIONAL", ids)
        created = outcome.findings[0]
        self.assertEqual(created.confidence, "certain")
        self.assertEqual(created.module, "kali")
        self.assertIn("3306", created.evidence)

    def test_disagreement_is_reported_not_resolved(self):
        # our sweep saw only 443; nmap sees 22, 443, 3306
        outcome = reconcile.reconcile_nmap(self.doc, self.target, [],
                                           portcheck_ports=[443])
        self.assertTrue(outcome.disagreements)
        detail = outcome.disagreements[0]["detail"]
        self.assertIn("22", detail)
        self.assertIn("our sweep did not", detail)

    def test_our_extra_ports_are_also_reported(self):
        outcome = reconcile.reconcile_nmap(self.doc, self.target, [],
                                           portcheck_ports=[443, 9999])
        self.assertTrue(any("nmap did not confirm" in d["detail"]
                            for d in outcome.disagreements))

    def test_service_banner_evidence_attached(self):
        banner = make_finding("BANNER-SERVER", evidence_text="Server: Apache/2.4.49")
        reconcile.reconcile_nmap(self.doc, self.target, [banner])
        self.assertIn("nmap version probe", banner.evidence)

    def test_no_hosts_is_a_note(self):
        outcome = reconcile.reconcile_nmap({"hosts": []}, self.target, [])
        self.assertTrue(outcome.notes)
        self.assertEqual(outcome.findings, [])


class TestReconcileTls(unittest.TestCase):
    def setUp(self):
        self.target = parse_target("https://demo.corp.example/")
        self.docs = {
            "sslscan": parsers.sslscan_xml(fixture("sslscan.xml")),
            "openssl": parsers.openssl_txt(fixture("openssl-brief.txt")),
        }

    def test_corroborates_obsolete_protocol(self):
        existing = make_finding("TLS-NEGOTIATED-OLD", evidence_text="TLSv1.0 accepted")
        outcome = reconcile.reconcile_tls("sslscan", self.docs, self.target, [existing])
        self.assertEqual(existing.confidence, "certain")
        self.assertIn("confirmed by sslscan", existing.evidence)
        self.assertTrue(outcome.corroborated)

    def test_creates_protocol_and_cipher_findings(self):
        outcome = reconcile.reconcile_tls("sslscan", self.docs, self.target, [])
        ids = [f.id for f in outcome.findings]
        self.assertIn("KALI-TLS-OLD-PROTOCOL", ids)
        self.assertIn("KALI-TLS-CIPHER-WEAK", ids)

    def test_engine_that_does_not_confirm_keeps_finding_hedged(self):
        existing = make_finding("TLS-NEGOTIATED-OLD", evidence_text="TLSv1.0 accepted")
        clean = {"sslscan": {"hosts": [{"protocols": [{"type": "tls", "version": "1.2",
                                                       "enabled": True}],
                                        "ciphers": [], "certificates": []}]}}
        outcome = reconcile.reconcile_tls("sslscan", clean, self.target, [existing])
        self.assertEqual(existing.confidence, "firm")
        self.assertTrue(any("did not confirm" in n for n in outcome.notes))

    def test_certificate_corroboration(self):
        expired = make_finding("TLS-CERT-SELF-SIGNED", evidence_text="self signed")
        reconcile.reconcile_tls("sslscan", self.docs, self.target, [expired])
        self.assertIn("self-signed", expired.evidence)

    def test_testssl_grade_recorded(self):
        docs = {"testssl.sh": parsers.testssl_json(fixture("testssl.json"))}
        outcome = reconcile.reconcile_tls("testssl.sh", docs, self.target, [])
        self.assertEqual(outcome.tech.get("tls_grade"), "B")


class TestReconcileTech(unittest.TestCase):
    def test_tech_fingerprint_is_info_only(self):
        target = parse_target("https://demo.corp.example/")
        outcome = reconcile.reconcile_tech(
            parsers.whatweb_json(fixture("whatweb.json")), target)
        self.assertTrue(outcome.tech)
        self.assertEqual(len(outcome.findings), 1)
        finding = outcome.findings[0]
        self.assertEqual(finding.id, "KALI-TECH-DETECTED")
        self.assertEqual(finding.severity, "info")
        self.assertEqual(finding.tier, "B")


class TestReconcileDiscovery(unittest.TestCase):
    def test_cap_is_applied(self):
        doc = parsers.nmap_xml(fixture("nmap-ping.xml"))
        outcome = reconcile.reconcile_discovery(doc, cap=1)
        self.assertTrue(any("cap" in n for n in outcome.notes))


# ---------------------------------------------------------------------------
# planner + merge + report block
# ---------------------------------------------------------------------------
class TestPlan(unittest.TestCase):
    def test_not_installed_entries_carry_install_hint(self):
        selection = plan("deep", discovery=True)
        for entry in selection["skipped"]:
            self.assertTrue(entry["reason"])
            self.assertIn("class", entry)

    def test_only_limits_selection(self):
        selection = plan("deep", only=["nmap"])
        self.assertTrue(all(name == "nmap" for name in selection["run"]))

    def test_refused_tool_in_only_list_is_skipped_not_run(self):
        selection = plan("standard", only=["sqlmap"])
        self.assertNotIn("sqlmap", selection["run"])
        self.assertTrue(any("class 4" in s["reason"] for s in selection["skipped"]))


class TestExecuteIntegration(unittest.TestCase):
    """End-to-end with fake tools standing in for nmap/sslscan."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.target = parse_target("https://demo.corp.example/")
        self._orig_path = kali_exec.tool_path
        self._orig_installed = kali_exec.is_installed
        self.fake = {}
        for name, body in (
                ("nmap", "cat '%s'" % os.path.join(FIXTURES, "nmap-standard.xml")),
                ("sslscan", "cat '%s'" % os.path.join(FIXTURES, "sslscan.xml")),
        ):
            path = os.path.join(self.tmp, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n" + body + "\n")
            os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
            self.fake[name] = path
        kali_exec.tool_path = lambda name: self.fake.get(name, self._orig_path(name))
        kali_exec.is_installed = lambda name: name in self.fake

    def tearDown(self):
        kali_exec.tool_path = self._orig_path
        kali_exec.is_installed = self._orig_installed
        self._tmp.cleanup()

    def test_execute_and_merge_end_to_end(self):
        existing = make_finding("TLS-NEGOTIATED-OLD", evidence_text="TLSv1.0 accepted")
        report, documents = execute(self.target, profile="standard",
                                    timeout=10, raw_dir=os.path.join(self.tmp, "raw"))
        self.assertTrue(report.enabled)
        self.assertIn("nmap", documents)
        self.assertIn("sslscan", documents)

        report, created = merge(report, documents, self.target, [existing],
                                portcheck_ports=[443, 22])
        self.assertEqual(existing.confidence, "certain")
        self.assertTrue(report.corroborated)
        self.assertTrue(created)
        self.assertTrue(report.disagreements)
        payload = report.to_dict()
        self.assertTrue(payload["enabled"])
        self.assertIn("kali", report.summary_line())

    def test_scope_check_blocks_execution(self):
        report, documents = execute(self.target, profile="standard", timeout=10,
                                   scope_check=lambda url: False)
        self.assertEqual(documents, {})
        self.assertTrue(report.errors)
        self.assertIn("outside the authorised scope", report.errors[0])

    def test_discovery_file_is_written_but_not_scanned(self):
        report = KaliReport(enabled=True, discovered=["203.0.113.10", "203.0.113.11"])
        path = write_discovery(report, os.path.join(self.tmp, "kali-discovered.txt"))
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("NOT scanned automatically", content)
        self.assertIn("https://203.0.113.10", content)

    def test_report_round_trips_through_json(self):
        report, documents = execute(self.target, profile="quick", timeout=10)
        json.dumps(report.to_dict())        # must be serialisable


class TestCorroborationDegree(unittest.TestCase):
    def test_levels(self):
        plain = [make_finding() for _ in range(4)]
        self.assertEqual(confidence.corroboration_degree(plain), "none")
        one = [make_finding() for _ in range(4)]
        one[0].evidence += " [confirmed by nmap: x]"
        self.assertEqual(confidence.corroboration_degree(one), "partial")
        most = [make_finding() for _ in range(4)]
        for finding in most[:3]:
            finding.evidence += " [confirmed by nmap: x]"
        self.assertEqual(confidence.corroboration_degree(most), "strong")
        self.assertEqual(confidence.corroboration_degree([]), "none")

    def test_disclosure_says_single_engine_when_nothing_corroborated(self):
        self.assertIn("Single-engine", confidence.disclosure("none"))
        self.assertIn("--kali", confidence.disclosure("none"))


# ---------------------------------------------------------------------------
# regressions found while building the example report
# ---------------------------------------------------------------------------
class TestBannerCorroborationPrecision(unittest.TestCase):
    """An Apache banner must never be "confirmed" by an SSH version probe."""

    def setUp(self):
        self.target = parse_target("https://demo.corp.example/")
        self.doc = parsers.nmap_xml(fixture("nmap-standard.xml"))

    def test_only_the_matching_probe_corroborates(self):
        """The fixture has OpenSSH on 22 and Apache on 443. An Apache banner must
        be confirmed by the 443 probe and must NOT cite the SSH probe."""
        banner = make_finding("BANNER-SERVER", evidence_text="server: Apache/2.4.49")
        reconcile.reconcile_nmap(self.doc, self.target, [banner])
        self.assertIn("[confirmed by nmap", banner.evidence)
        self.assertIn("Apache", banner.evidence)
        self.assertNotIn("OpenSSH", banner.evidence)

    def test_an_ssh_only_host_does_not_confirm_an_apache_banner(self):
        banner = make_finding("BANNER-SERVER", evidence_text="server: Apache/2.4.49")
        doc = parsers.nmap_xml(fixture("nmap-standard.xml"))
        doc["hosts"][0]["ports"] = [p for p in doc["hosts"][0]["ports"]
                                    if p["port"] == 22]
        reconcile.reconcile_nmap(doc, self.target, [banner])
        self.assertNotIn("[confirmed by nmap", banner.evidence)
        self.assertEqual(banner.confidence, "firm")


class TestMethodMatrixEvidence(unittest.TestCase):
    def test_no_allow_header_means_no_claim(self):
        from wmscore import checks_v2
        from wmscore.http_util import Response

        class Client:
            def __init__(self, response):
                self._response = response

            def request(self, method, url, **kwargs):
                return self._response

        resp = Response(url="https://x/", status=200)
        resp.headers = {}
        resp.header_list = []
        self.assertEqual(checks_v2.check_method_matrix(Client(resp), "https://x/"), [])

    def test_cors_header_is_named_in_the_evidence(self):
        from wmscore import checks_v2
        from wmscore.http_util import Response

        class Client:
            def __init__(self, response):
                self._response = response

            def request(self, method, url, **kwargs):
                return self._response

        resp = Response(url="https://x/", status=200)
        resp.headers = {"access-control-allow-methods": "GET, PUT"}
        resp.header_list = [("access-control-allow-methods", "GET, PUT")]
        findings = checks_v2.check_method_matrix(Client(resp), "https://x/")
        self.assertTrue(findings)
        self.assertIn("Access-Control-Allow-Methods", findings[0].evidence)


if __name__ == "__main__":
    unittest.main(verbosity=2)
