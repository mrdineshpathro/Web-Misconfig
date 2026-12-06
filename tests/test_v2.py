#!/usr/bin/env python3
"""Tests for the v2 feature set (no network required).

Coverage map, one class per module:

  TestSuppress    - rules, expiry, missing justification, glob matching
  TestBaseline    - new/known/fixed/escalated/deescalated
  TestConfidence  - ladder, edge fingerprinting, direct vs hedged evidence
  TestProfile     - YAML subset, unknown-key rejection, overrides, expansion
  TestScope       - exact host, wildcard, port, prefix, refusal, authz file
  TestFormats     - CSV header/rows, Markdown structure, SARIF 2.1.0 shape
  TestEvidence    - bundle shape, redaction, curl export, replay states
  TestDiff        - fixed/added/regressed/improved
  TestSchemas     - report/evidence schema validity of a real result
  TestCatalogue   - catalogue is current and ids are well formed
  TestChecksV2    - the new check packs against synthetic responses
"""

import datetime
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from wmscore import baseline, checks_v2, confidence, diff, evidence, formats  # noqa: E402
from wmscore import profile, schemas, scope, suppress  # noqa: E402
from wmscore.findings import Finding, sort_findings  # noqa: E402
from wmscore.http_util import Response  # noqa: E402


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def make_response(status=200, url="https://example.com/", headers=None, body=b"<html></html>"):
    resp = Response(url=url, status=status, reason="OK")
    resp.headers = {k.lower(): v for k, v in (headers or {}).items()}
    resp.header_list = list((headers or {}).items())
    resp.body = body
    resp.elapsed = 0.012
    return resp


def make_finding(fid="HDR-CSP", url="https://example.com/", severity="medium",
                 module="python-core", evidence_text="Response has no CSP header"):
    return Finding(id=fid, title=f"title {fid}", severity=severity,
                   category="headers", url=url, evidence=evidence_text,
                   remediation="fix it", reference="https://example.com/ref",
                   module=module, cwe="CWE-693", cvss=4.3)


def write(tmpdir, name, content):
    path = os.path.join(tmpdir, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()


# ---------------------------------------------------------------------------
# suppression
# ---------------------------------------------------------------------------
class TestSuppress(TempDirCase):
    GOOD = """version: 1
rules:
  - id: HDR-CSP
    reason: "accepted risk"
    ticket: SEC-9
    expires: {expiry}
"""

    def _expiry(self):
        return (datetime.date.today() + datetime.timedelta(days=30)).isoformat()

    def test_valid_rule_is_applied(self):
        path = write(self.tmp, "s.yml", self.GOOD.format(expiry=self._expiry()))
        rules = suppress.load(path)
        self.assertEqual(len(rules.rules), 1)
        findings, matched = suppress.apply([make_finding()], rules)
        self.assertEqual(matched, 1)
        self.assertTrue(findings[0].suppressed)
        self.assertIn("accepted risk", findings[0].suppression_reason)
        self.assertIn("SEC-9", findings[0].suppression_reason)

    def test_expired_rule_stops_matching_and_warns(self):
        path = write(self.tmp, "s.yml", self.GOOD.format(expiry="2020-01-01"))
        rules = suppress.load(path)
        findings, matched = suppress.apply([make_finding()], rules)
        self.assertEqual(matched, 0)
        self.assertFalse(findings[0].suppressed)
        self.assertTrue(any("expired" in w for w in rules.warnings))

    def test_missing_reason_is_rejected(self):
        path = write(self.tmp, "s.yml",
                     "version: 1\nrules:\n  - id: HDR-CSP\n    expires: 2030-01-01\n")
        rules = suppress.load(path)
        self.assertEqual(rules.rules, [])
        self.assertTrue(any("no reason" in w for w in rules.warnings))

    def test_missing_expiry_is_rejected(self):
        path = write(self.tmp, "s.yml",
                     "version: 1\nrules:\n  - id: HDR-CSP\n    reason: because\n")
        rules = suppress.load(path)
        self.assertEqual(rules.rules, [])
        self.assertTrue(any("expiry" in w for w in rules.warnings))

    def test_glob_id_and_url(self):
        path = write(self.tmp, "s.yml", """version: 1
rules:
  - id: "HDR-*"
    url: "https://legacy.example.com/*"
    reason: legacy host
    expires: 2030-01-01
""")
        rules = suppress.load(path)
        findings = [make_finding("HDR-CSP", "https://legacy.example.com/a"),
                    make_finding("HDR-HSTS", "https://www.example.com/a")]
        findings, matched = suppress.apply(findings, rules)
        self.assertEqual(matched, 1)
        self.assertTrue(findings[0].suppressed)
        self.assertFalse(findings[1].suppressed)

    def test_json_suppression_file(self):
        payload = json.dumps({"version": 1, "rules": [
            {"id": "HDR-CSP", "reason": "json", "expires": "2030-01-01"}]})
        path = write(self.tmp, "s.json", payload)
        self.assertEqual(len(suppress.load(path).rules), 1)

    def test_missing_file_is_not_an_error(self):
        rules = suppress.load(os.path.join(self.tmp, "nope.yml"))
        self.assertEqual(rules.rules, [])
        self.assertEqual(rules.warnings, [])

    def test_template_parses_back(self):
        path = write(self.tmp, "t.yml", suppress.template())
        rules = suppress.load(path)
        self.assertEqual(rules.warnings, [])
        self.assertEqual(rules.rules, [])


# ---------------------------------------------------------------------------
# baseline
# ---------------------------------------------------------------------------
class TestBaseline(TempDirCase):
    def _baseline(self, entries):
        payload = {"findings": [f.to_dict() for f in entries]}
        return baseline.load(write(self.tmp, "b.json", json.dumps(payload)))

    def test_new_and_known(self):
        base = self._baseline([make_finding("HDR-CSP")])
        findings = [make_finding("HDR-CSP"), make_finding("HDR-HSTS")]
        new, info = baseline.compare(findings, base)
        self.assertEqual(info["known"], 1)
        self.assertEqual(info["new"], 1)
        self.assertEqual([f.id for f in new], ["HDR-HSTS"])

    def test_fixed_counted_when_finding_disappears(self):
        base = self._baseline([make_finding("HDR-CSP"), make_finding("HDR-HSTS")])
        new, info = baseline.compare([make_finding("HDR-CSP")], base)
        self.assertEqual(info["fixed"], 1)
        self.assertEqual(new, [])

    def test_escalation_is_surfaced(self):
        base = self._baseline([make_finding("HDR-CSP", severity="low")])
        findings = [make_finding("HDR-CSP", severity="critical")]
        new, info = baseline.compare(findings, base)
        self.assertEqual(info["escalated"], 1)
        self.assertEqual(len(new), 1)
        self.assertIn("escalated", new[0].hint)

    def test_deescalation_not_surfaced(self):
        base = self._baseline([make_finding("HDR-CSP", severity="high")])
        new, info = baseline.compare([make_finding("HDR-CSP", severity="low")], base)
        self.assertEqual(info["deescalated"], 1)
        self.assertEqual(new, [])

    def test_missing_baseline_is_graceful(self):
        base = baseline.load(os.path.join(self.tmp, "missing.json"))
        self.assertFalse(base)
        new, info = baseline.compare([make_finding()], base)
        self.assertEqual(info["baseline"], None)
        self.assertEqual(len(new), 1)

    def test_bare_array_baseline_accepted(self):
        payload = json.dumps([make_finding("HDR-CSP").to_dict()])
        base = baseline.load(write(self.tmp, "arr.json", payload))
        self.assertEqual(len(base.findings), 1)


# ---------------------------------------------------------------------------
# confidence
# ---------------------------------------------------------------------------
class TestConfidence(unittest.TestCase):
    def test_direct_evidence_is_certain(self):
        findings = [make_finding("COOKIE-NO-SECURE")]
        confidence.assign(findings)
        self.assertEqual(findings[0].confidence, "certain")

    def test_absence_claims_cap_at_firm(self):
        findings = [make_finding("HDR-CSP")]
        confidence.assign(findings)
        self.assertEqual(findings[0].confidence, "firm")

    def test_timing_checks_are_tentative(self):
        findings = [make_finding("TIMING-UNSTABLE")]
        confidence.assign(findings)
        self.assertEqual(findings[0].confidence, "tentative")

    def test_proxy_downgrades_header_findings(self):
        findings = [make_finding("HDR-CSP")]
        confidence.assign(findings, edge={"behind_proxy": True,
                                          "detected": ["cloudflare"]})
        self.assertEqual(findings[0].confidence, "tentative")
        self.assertIn("cloudflare", findings[0].hint)

    def test_corroboration_upgrades_to_certain(self):
        finding = make_finding("HDR-CSP",
                               evidence_text="no CSP [confirmed by timing]")
        confidence.assign([finding])
        self.assertEqual(finding.confidence, "certain")

    def test_fingerprint_detects_cloudflare(self):
        edge = confidence.fingerprint({"server": "cloudflare",
                                       "cf-ray": "abc123"})
        self.assertIn("cloudflare", edge["detected"])
        self.assertTrue(edge["behind_proxy"])

    def test_fingerprint_plain_apache_is_not_proxy(self):
        edge = confidence.fingerprint({"server": "Apache/2.4.49"})
        self.assertIn("apache", edge["detected"])
        self.assertFalse(edge["behind_proxy"])

    def test_response_fingerprint_ignores_volatile_headers(self):
        a = confidence.response_fingerprint(
            200, {"Date": "Mon, 1 Jan", "ETag": '"x"', "Server": "nginx"}, b"a" * 100)
        b = confidence.response_fingerprint(
            200, {"Date": "Tue, 2 Jan", "ETag": '"y"', "Server": "nginx"}, b"a" * 100)
        self.assertEqual(a, b)


# ---------------------------------------------------------------------------
# profile
# ---------------------------------------------------------------------------
class TestProfile(TempDirCase):
    def test_loads_defaults_and_targets(self):
        path = write(self.tmp, "wms.yml", """version: 1
name: acme
defaults:
  threads: 4
  rate_limit: 5
  modules: [tls, js]
targets:
  - https://a.example.com
  - url: https://b.example.com
    rate_limit: 2
""")
        prof = profile.load(path)
        self.assertEqual(prof.name, "acme")
        self.assertEqual(len(prof.targets), 2)
        self.assertEqual(prof.for_target(prof.targets[1])["rate_limit"], 2)
        self.assertEqual(prof.for_target(prof.targets[0])["threads"], 4)

    def test_unknown_default_is_rejected(self):
        path = write(self.tmp, "w.yml",
                     "version: 1\ndefaults:\n  threds: 4\ntargets:\n  - https://a.example.com\n")
        with self.assertRaises(profile.ProfileError):
            profile.load(path)

    def test_missing_targets_is_rejected(self):
        path = write(self.tmp, "w.yml", "version: 1\ndefaults:\n  threads: 4\n")
        with self.assertRaises(profile.ProfileError):
            profile.load(path)

    def test_invalid_target_url_is_rejected(self):
        path = write(self.tmp, "w.yml", "version: 1\ntargets:\n  - not-a-url\n")
        with self.assertRaises(profile.ProfileError):
            profile.load(path)

    def test_negative_threads_rejected(self):
        path = write(self.tmp, "w.yml",
                     "version: 1\ndefaults:\n  threads: 0\ntargets:\n  - https://a.example.com\n")
        with self.assertRaises(profile.ProfileError):
            profile.load(path)

    def test_output_placeholders_expand(self):
        prof = profile.Profile(defaults={"output": "reports/{host}-{date}.html"})
        out = prof.expand_output(prof.defaults["output"], "a.example.com")
        self.assertIn("a.example.com", out)
        self.assertIn(datetime.date.today().isoformat(), out)

    def test_skeleton_parses(self):
        path = write(self.tmp, "s.yml", profile.skeleton())
        prof = profile.load(path)
        self.assertEqual(len(prof.targets), 2)


# ---------------------------------------------------------------------------
# scope
# ---------------------------------------------------------------------------
class TestScope(TempDirCase):
    def setUp(self):
        super().setUp()
        from wmscore.target import parse_target
        self.target = parse_target("https://app.example.com/dashboard/")
        self.scope = scope.Scope.from_target(self.target)

    def test_same_host_allowed(self):
        self.assertTrue(self.scope.check("https://app.example.com/x").allowed)

    def test_other_host_refused(self):
        decision = self.scope.check("https://evil.example.com/x")
        self.assertFalse(decision.allowed)

    def test_scheme_change_refused(self):
        self.assertFalse(self.scope.check("http://app.example.com/").allowed)

    def test_wildcard_subdomain(self):
        self.scope.add("https://*.example.com")
        self.assertTrue(self.scope.check("https://api.example.com/v1").allowed)
        self.assertFalse(self.scope.check("https://example.org/").allowed)

    def test_port_must_match(self):
        self.assertFalse(self.scope.check("https://app.example.com:8443/").allowed)

    def test_bad_entry_rejected(self):
        with self.assertRaises(scope.ScopeError):
            self.scope.add("app.example.com")

    def test_require_records_refusal(self):
        with self.assertRaises(scope.ScopeError):
            self.scope.require("https://evil.example.com/")
        self.assertEqual(len(self.scope.refusals), 1)

    def test_authz_file_requires_authorised_by(self):
        path = write(self.tmp, "a.txt", "engagement: X\nscope:\n  - https://a.example.com\n")
        with self.assertRaises(scope.ScopeError):
            scope.load_authz(path)

    def test_authz_file_expired_is_rejected(self):
        path = write(self.tmp, "a.txt",
                     "authorised_by: Jane\nvalid_until: 2020-01-01\n"
                     "scope:\n  - https://a.example.com\n")
        with self.assertRaises(scope.ScopeError):
            scope.load_authz(path)

    def test_authz_file_valid(self):
        path = write(self.tmp, "a.txt",
                     "engagement: ACME\nauthorised_by: Jane <jane@acme.example>\n"
                     "valid_until: 2030-01-01\nscope:\n  - https://a.example.com\n")
        loaded = scope.load_authz(path)
        self.assertEqual(loaded.engagement, "ACME")
        self.assertEqual(len(loaded.entries), 1)


# ---------------------------------------------------------------------------
# formats
# ---------------------------------------------------------------------------
def sample_result():
    findings = [make_finding("HDR-CSP", severity="medium"),
                make_finding("COOKIE-NO-SECURE", severity="high")]
    confidence.assign(findings)
    plain = [f.to_dict() for f in sort_findings(findings)]
    return {
        "schema": "wms/report/2",
        "tool": "Web Misconfiguration Scanner",
        "version": "2.0.0",
        "generated_at": "2026-01-14T09:12:04Z",
        "target": {"url": "https://demo.corp.example/", "scheme": "https",
                   "host": "demo.corp.example", "port": 443},
        "risk_score": 42, "grade": "D",
        "summary": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0},
        "confidence_summary": {"certain": 1, "firm": 1, "tentative": 0},
        "findings": plain,
        "modules": [],
        "disclaimer": "authorized testing only",
    }


class TestFormats(unittest.TestCase):
    def test_csv_has_header_and_one_row_per_finding(self):
        text = formats.to_csv(sample_result())
        lines = text.strip().splitlines()
        self.assertEqual(lines[0].split(",")[0], "id")
        self.assertEqual(len(lines), 3)

    def test_markdown_contains_summary_and_findings(self):
        text = formats.to_markdown(sample_result())
        self.assertIn("# Web Misconfiguration Report", text)
        self.assertIn("| Severity | Count |", text)
        self.assertIn("### 1.", text)
        self.assertIn("confidence", text)

    def test_sarif_shape(self):
        sarif = json.loads(formats.to_sarif(sample_result()))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "WebMisconfigurationScanner")
        self.assertEqual(len(run["results"]), 2)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 2)
        self.assertEqual(run["results"][0]["ruleId"], "COOKIE-NO-SECURE")
        self.assertIn("security-severity", run["tool"]["driver"]["rules"][0]["properties"])

    def test_sarif_levels_map_from_severity(self):
        sarif = json.loads(formats.to_sarif(sample_result()))
        levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
        self.assertEqual(levels["COOKIE-NO-SECURE"], "error")
        self.assertEqual(levels["HDR-CSP"], "warning")

    def test_suppressed_findings_excluded_from_sarif(self):
        result = sample_result()
        result["findings"][0]["suppressed"] = True
        sarif = json.loads(formats.to_sarif(result))
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)


# ---------------------------------------------------------------------------
# evidence
# ---------------------------------------------------------------------------
class TestEvidence(TempDirCase):
    def test_bundle_shape_and_redaction(self):
        resp = make_response(headers={"Set-Cookie": "sid=SECRETVALUE; Path=/",
                                      "Content-Type": "text/html"})
        bundle = evidence.from_response(make_finding(), resp, assertion="no CSP")
        self.assertEqual(bundle["schema"], evidence.SCHEMA)
        self.assertEqual(bundle["response"]["status"], 200)
        self.assertNotIn("SECRETVALUE", json.dumps(bundle))
        self.assertIn("sid=", json.dumps(bundle))
        self.assertTrue(bundle["replay"].startswith("curl "))
        self.assertIn("body_sha256", bundle["response"])

    def test_writer_creates_index(self):
        writer = evidence.EvidenceWriter(os.path.join(self.tmp, "ev"))
        finding = make_finding()
        resp = make_response()
        path = writer.add(finding, evidence.from_response(finding, resp))
        writer.close(meta={"target": "x"})
        self.assertTrue(os.path.isfile(path))
        self.assertIsNotNone(finding.evidence_id)
        with open(os.path.join(self.tmp, "ev", "index.json"), encoding="utf-8") as fh:
            index = json.load(fh)
        self.assertEqual(len(index["bundles"]), 1)

    def test_export_curl_skips_suppressed(self):
        result = sample_result()
        result["findings"][0]["suppressed"] = True
        script = evidence.export_curl(result)
        self.assertIn("#!/usr/bin/env bash", script)
        self.assertEqual(script.count("curl -sS"), 1)

    def test_replay_detects_fixed_header(self):
        bundle = {"finding": {"id": "HDR-CSP"}, "request": {"url": "https://x/"},
                  "response": {"status": 200}}
        fixed = evidence.replay_assertion(
            bundle, make_response(headers={"Content-Security-Policy": "default-src 'self'"}))
        self.assertEqual(fixed["state"], "fixed")
        still = evidence.replay_assertion(bundle, make_response())
        self.assertEqual(still["state"], "still-failing")

    def test_replay_inconclusive_on_error(self):
        bundle = {"finding": {"id": "HDR-CSP"}, "request": {"url": "https://x/"},
                  "response": {"status": 200}}
        failed = Response(url="https://x/")
        failed.error = "timeout"
        self.assertEqual(evidence.replay_assertion(bundle, failed)["state"],
                         "inconclusive")


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------
class TestDiff(unittest.TestCase):
    def _result(self, findings, score=50):
        return {"target": {"url": "https://x/"}, "risk_score": score, "grade": "D",
                "findings": [f.to_dict() for f in findings]}

    def test_classifies_changes(self):
        old = self._result([make_finding("A-ONE"), make_finding("B-TWO"),
                            make_finding("C-THREE", severity="low")], score=70)
        new = self._result([make_finding("A-ONE"),
                            make_finding("C-THREE", severity="high"),
                            make_finding("D-FOUR")], score=40)
        delta = diff.compare(old, new)
        self.assertEqual([f["id"] for f in delta["fixed"]], ["B-TWO"])
        self.assertEqual([f["id"] for f in delta["added"]], ["D-FOUR"])
        self.assertEqual([f["id"] for f in delta["regressed"]], ["C-THREE"])
        self.assertEqual(delta["unchanged"], 1)

    def test_text_and_markdown_render(self):
        old = self._result([make_finding("A-ONE")], score=70)
        new = self._result([], score=0)
        delta = diff.compare(old, new)
        self.assertIn("REPORT DIFF", diff.to_text(delta))
        self.assertIn("Scan diff", diff.to_markdown(delta))
        self.assertIn("improved", diff.to_markdown(delta))


# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------
def _validate(value, schema, path="$"):
    """Tiny draft-07 subset validator: type, required, enum, const, pattern."""
    import re
    errors = []
    types = schema.get("type")
    if types:
        types = types if isinstance(types, list) else [types]
        pytypes = {"object": dict, "array": list, "string": str, "integer": int,
                   "number": (int, float), "boolean": bool, "null": type(None)}
        if not any(isinstance(value, pytypes[t]) and not (t == "integer" and isinstance(value, bool))
                   for t in types):
            return [f"{path}: expected {types}, got {type(value).__name__}"]
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum")
    if "pattern" in schema and isinstance(value, str):
        if not re.search(schema["pattern"], value):
            errors.append(f"{path}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing required '{key}'")
        for key, subschema in (schema.get("properties") or {}).items():
            if key in value:
                errors.extend(_validate(value[key], subschema, f"{path}.{key}"))
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            errors.extend(_validate(item, schema["items"], f"{path}[{index}]"))
    return errors


class TestSchemas(unittest.TestCase):
    def test_sample_result_matches_report_schema(self):
        self.assertEqual(_validate(sample_result(), schemas.REPORT_SCHEMA), [])

    def test_target_release_type(self):
        bad = sample_result()
        bad["risk_score"] = "high"
        self.assertTrue(_validate(bad, schemas.REPORT_SCHEMA))

    def test_evidence_bundle_matches_schema(self):
        bundle = evidence.from_response(make_finding(), make_response())
        self.assertEqual(_validate(bundle, schemas.EVIDENCE_SCHEMA), [])

    def test_committed_schema_files_match_code(self):
        for name, schema in (("report-v2.json", schemas.REPORT_SCHEMA),
                             ("evidence-v1.json", schemas.EVIDENCE_SCHEMA),
                             ("finding-v2.json", schemas.FINDING_SCHEMA)):
            path = os.path.join(ROOT, "schemas", name)
            self.assertTrue(os.path.isfile(path), f"{name} missing - run make schemas")
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), schema, f"{name} is stale")


# ---------------------------------------------------------------------------
# catalogue
# ---------------------------------------------------------------------------
class TestCatalogue(unittest.TestCase):
    def setUp(self):
        path = os.path.join(ROOT, "rules", "catalogue.json")
        self.assertTrue(os.path.isfile(path), "rules/catalogue.json missing")
        with open(path, encoding="utf-8") as fh:
            self.catalogue = json.load(fh)
        self.checks = {c["id"]: c for c in self.catalogue["checks"]}

    def test_counts_are_consistent(self):
        counts = self.catalogue["counts"]
        self.assertEqual(counts["total"], len(self.checks))
        self.assertEqual(counts["tier_a"] + counts["tier_b"] + counts["tier_c"],
                         counts["total"])

    def test_ids_are_well_formed_and_unique(self):
        self.assertEqual(len(self.checks), len(self.catalogue["checks"]))
        for cid in self.checks:
            self.assertRegex(cid, r"^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$")

    def test_every_check_has_valid_metadata(self):
        for cid, entry in self.checks.items():
            self.assertIn(entry["severity"], ("critical", "high", "medium", "low", "info"))
            self.assertIn(entry["tier"], ("A", "B", "C"))
            self.assertTrue(entry["title"])
            self.assertTrue(entry["module"])

    def test_v2_checks_are_present(self):
        for cid in ("HDR-COOP", "HDR-CORP", "CACHE-NO-CONTROL", "META-NO-SRI",
                    "COOKIE-SAMESITE-NONE-INSECURE", "ERROR-PY-TRACEBACK",
                    "REDIRECT-DOWNGRADE", "METHOD-TRACE-ENABLED"):
            self.assertIn(cid, self.checks)

    def test_catalogue_is_current(self):
        import subprocess
        result = subprocess.run([sys.executable,
                                 os.path.join(ROOT, "tools", "build_catalogue.py"),
                                 "--check"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


# ---------------------------------------------------------------------------
# the v2 check packs
# ---------------------------------------------------------------------------
class TestChecksV2(unittest.TestCase):
    def ids(self, findings):
        return {f.id for f in findings}

    def test_modern_headers_missing(self):
        ids = self.ids(checks_v2.check_modern_headers(make_response()))
        self.assertTrue({"HDR-COOP", "HDR-CORP", "HDR-COEP"} <= ids)

    def test_modern_headers_present(self):
        resp = make_response(headers={"Cross-Origin-Opener-Policy": "same-origin",
                                      "Cross-Origin-Resource-Policy": "same-origin",
                                      "Cross-Origin-Embedder-Policy": "require-corp"})
        self.assertEqual(checks_v2.check_modern_headers(resp), [])

    def test_csp_quality_flags_unsafe_inline(self):
        resp = make_response(headers={
            "Content-Security-Policy":
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "object-src 'none'; report-to csp"})
        self.assertIn("CSP-UNSAFE-INLINE", self.ids(checks_v2.check_modern_headers(resp)))

    def test_csp_quality_flags_missing_frame_ancestors(self):
        resp = make_response(headers={
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; report-to x"})
        self.assertIn("CSP-NO-FRAME-ANCESTORS",
                      self.ids(checks_v2.check_modern_headers(resp)))

    def test_good_csp_is_clean(self):
        resp = make_response(headers={
            "Content-Security-Policy":
                "default-src 'self'; object-src 'none'; frame-ancestors 'none'; "
                "report-to csp; cross-origin-opener-policy: same-origin",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp"})
        self.assertEqual(checks_v2.check_modern_headers(resp), [])

    def test_cache_control_missing_on_session_page(self):
        resp = make_response(headers={"Set-Cookie": "sid=abc; Path=/"})
        self.assertIn("CACHE-NO-CONTROL",
                      self.ids(checks_v2.check_cache_control(resp, "/account")))

    def test_cache_public_sensitive(self):
        resp = make_response(headers={"Cache-Control": "public, max-age=600",
                                      "Set-Cookie": "sid=abc; Path=/"})
        self.assertIn("CACHE-PUBLIC-SENSITIVE",
                      self.ids(checks_v2.check_cache_control(resp, "/login")))

    def test_vary_origin_missing(self):
        resp = make_response(headers={"Access-Control-Allow-Origin": "https://a.example"})
        self.assertIn("CACHE-VARY-ORIGIN", self.ids(checks_v2.check_cache_control(resp)))

    def test_metadata_sri_and_noopener(self):
        body = (b"<html><script src='https://cdn.example.net/a.js'></script>"
                b"<a target='_blank' href='https://x'>x</a></html>")
        ids = self.ids(checks_v2.check_html_metadata(make_response(body=body)))
        self.assertIn("META-NO-SRI", ids)
        self.assertIn("META-NOOPENER", ids)

    def test_metadata_sri_satisfied(self):
        body = (b"<html><script src='https://cdn.example.net/a.js' "
                b"integrity='sha384-abc' crossorigin='anonymous'></script></html>")
        ids = self.ids(checks_v2.check_html_metadata(make_response(body=body)))
        self.assertNotIn("META-NO-SRI", ids)

    def test_metadata_mixed_content(self):
        body = b"<html><img src='http://insecure.example/x.png'></html>"
        ids = self.ids(checks_v2.check_html_metadata(make_response(body=body)))
        self.assertIn("META-MIXED-CONTENT", ids)

    def test_cookie_scope_samesite_none_without_secure(self):
        resp = make_response(headers={"Set-Cookie": "sid=abc; SameSite=None; Path=/"})
        self.assertIn("COOKIE-SAMESITE-NONE-INSECURE",
                      self.ids(checks_v2.check_cookie_scope(resp)))

    def test_cookie_broad_domain(self):
        resp = make_response(url="https://app.example.com/",
                             headers={"Set-Cookie": "sid=abc; Domain=example.com; Path=/"})
        self.assertIn("COOKIE-BROAD-DOMAIN",
                      self.ids(checks_v2.check_cookie_scope(resp)))

    def test_cookie_low_entropy_detected(self):
        resp = make_response(headers={"Set-Cookie": "sessionid=11111111; Path=/"})
        self.assertIn("COOKIE-LOW-ENTROPY",
                      self.ids(checks_v2.check_cookie_scope(resp)))

    def test_cookie_host_prefix_misuse(self):
        resp = make_response(headers={"Set-Cookie": "__Host-sid=abc; Domain=example.com; Path=/"})
        self.assertIn("COOKIE-HOST-PREFIX-MISUSE",
                      self.ids(checks_v2.check_cookie_scope(resp)))

    def test_content_type_missing(self):
        resp = make_response(headers={}, body=b"<html></html>")
        self.assertIn("CTYPE-MISSING", self.ids(checks_v2.check_content_type(resp)))

    def test_content_type_no_charset(self):
        resp = make_response(headers={"Content-Type": "text/html"}, body=b"<html></html>")
        self.assertIn("CTYPE-NO-CHARSET", self.ids(checks_v2.check_content_type(resp)))

    def test_content_type_js_wrong(self):
        resp = make_response(url="https://x.example/app.js",
                             headers={"Content-Type": "text/plain"}, body=b"var a=1;")
        self.assertIn("CTYPE-JS-WRONG", self.ids(checks_v2.check_content_type(resp)))

    def test_error_page_traceback(self):
        body = b"<html>Traceback (most recent call last):\n  File 'x.py'</html>"
        resp = make_response(status=500, body=body)
        self.assertIn("ERROR-PY-TRACEBACK",
                      self.ids(checks_v2.check_error_page(FakeClient([resp]), "https://x/")))

    def test_error_page_clean(self):
        resp = make_response(status=404, body=b"<html>Not found</html>")
        self.assertEqual(checks_v2.check_error_page(FakeClient([resp]), "https://x/"), [])

    def test_third_party_inventory(self):
        body = b"<html><script src='https://a.cdn/x.js'></script>" \
               b"<link href='https://b.cdn/y.css'></html>"
        ids = self.ids(checks_v2.check_third_party_inventory(make_response(body=body)))
        self.assertIn("META-THIRD-PARTIES", ids)

    def test_third_party_none_when_first_party_only(self):
        body = b"<html><script src='/local.js'></script></html>"
        self.assertEqual(checks_v2.check_third_party_inventory(make_response(body=body)), [])

    def test_redirect_chain_downgrade_and_private(self):
        client = FakeClient([
            make_response(status=301, url="https://x.example/",
                          headers={"Location": "http://127.0.0.1/admin"}),
        ])
        ids = self.ids(checks_v2.check_redirect_chain(client, "https://x.example/"))
        self.assertIn("REDIRECT-DOWNGRADE", ids)
        self.assertIn("REDIRECT-PRIVATE-TARGET", ids)

    def test_redirect_chain_loop(self):
        client = FakeClient([
            make_response(status=302, url="https://x.example/a", headers={"Location": "/b"}),
            make_response(status=302, url="https://x.example/b", headers={"Location": "/a"}),
        ])
        ids = self.ids(checks_v2.check_redirect_chain(client, "https://x.example/a"))
        self.assertIn("REDIRECT-LOOP", ids)

    def test_method_matrix_ok_advertising_dangerous_methods(self):
        client = FakeClient([
            make_response(status=200, url="https://x.example/",
                          headers={"Allow": "GET, PUT, DELETE, TRACE"}),
        ])
        ids = self.ids(checks_v2.check_method_matrix(client, "https://x.example/"))
        self.assertTrue({"METHOD-PUT", "METHOD-DELETE", "METHOD-TRACE-ALLOWED"} <= ids)

    def test_method_matrix_healthy_server(self):
        client = FakeClient([
            make_response(status=200, url="https://x.example/", headers={"Allow": "GET, HEAD"}),
            make_response(status=405, url="https://x.example/"),
        ])
        self.assertEqual(checks_v2.check_method_matrix(client, "https://x.example/"), [])

    def test_method_matrix_findings_are_tier_b(self):
        client = FakeClient([
            make_response(status=200, url="https://x.example/",
                          headers={"Allow": "GET, PUT"})])
        findings = checks_v2.check_method_matrix(client, "https://x.example/")
        self.assertTrue(findings)
        self.assertTrue(all(f.tier == "B" for f in findings))

    def test_robots_reality_reports_existing_hidden_path(self):
        client = FakeClient([make_response(status=200, url="https://x.example/admin/")])
        robots = "User-agent: *\nDisallow: /admin/\n"
        ids = self.ids(checks_v2.check_robots_reality(client, "https://x.example/", robots))
        self.assertIn("ROBOTS-PATH-EXISTS", ids)

    def test_robots_reality_ignores_absent_path(self):
        client = FakeClient([make_response(status=404, url="https://x.example/admin/")])
        robots = "User-agent: *\nDisallow: /admin/\n"
        self.assertEqual(checks_v2.check_robots_reality(
            client, "https://x.example/", robots), [])


class FakeClient:
    """Minimal stand-in for http_util.Client: replays canned responses."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def _next(self, method, url):
        self.calls.append((method, url))
        if self._responses:
            resp = self._responses.pop(0)
        else:
            resp = make_response(status=404, url=url)
        if url != resp.url:
            resp.url = url
        return resp

    def get(self, url, **kwargs):
        return self._next("GET", url)

    def head(self, url, **kwargs):
        return self._next("HEAD", url)

    def request(self, method, url, **kwargs):
        return self._next(method, url)


# ---------------------------------------------------------------------------
# CLI integration (no network: mock server is not needed for these)
# ---------------------------------------------------------------------------
class TestCliV2(unittest.TestCase):
    def _run(self, *argv):
        import subprocess
        return subprocess.run([sys.executable, os.path.join(ROOT, "main.py"), *argv],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)

    def test_list_checks_is_machine_readable_on_stdout(self):
        result = self._run("--list-checks")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("BANNER-SERVER", result.stdout)
        self.assertIn("checks:", result.stdout)
        # the banner must not pollute stdout
        self.assertNotIn("WEB MISCONFIGURATION SCANNER", result.stdout)

    def test_init_writes_suppression_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            import subprocess
            result = subprocess.run(
                [sys.executable, os.path.join(ROOT, "main.py"), "--init", "suppress"],
                capture_output=True, text=True, cwd=tmp, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.isfile(os.path.join(tmp, ".wms-suppress.yml")))

    def test_init_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            import subprocess
            for _ in range(2):
                result = subprocess.run(
                    [sys.executable, os.path.join(ROOT, "main.py"), "--init", "profile"],
                    capture_output=True, text=True, cwd=tmp, timeout=60)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("already exists", result.stderr + result.stdout)

    def test_diff_exit_code_reflects_regressions(self):
        result = sample_result()
        worse = sample_result()
        worse["findings"].append({
            "id": "TLS-CERT-EXPIRED", "title": "expired", "severity": "critical",
            "category": "tls", "url": "https://demo.corp.example/", "module": "tlscheck",
            "confidence": "certain", "tier": "A", "evidence": "", "remediation": "",
            "reference": "", "cwe": None, "cvss": 9.1, "suppressed": False,
            "suppression_reason": "", "evidence_id": None, "hint": ""})
        with tempfile.TemporaryDirectory() as tmp:
            old = write(tmp, "old.json", json.dumps(result))
            new = write(tmp, "new.json", json.dumps(worse))
            out = self._run("--diff", old, new)
        self.assertEqual(out.returncode, 2)
        self.assertIn("REPORT DIFF", out.stdout)
        self.assertIn("TLS-CERT-EXPIRED", out.stdout)

    def test_version_is_v2(self):
        from wmscore import __version__
        result = self._run("--version")
        self.assertIn(__version__, result.stdout)
        self.assertTrue(__version__.startswith("2."), __version__)


if __name__ == "__main__":
    unittest.main(verbosity=2)
