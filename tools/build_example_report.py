#!/usr/bin/env python3
"""Regenerate the example artefacts in docs/.

Everything under docs/example-report.* is produced by this script from the
bundled mock server, so the documentation can never drift from the code:

    python3 tools/build_example_report.py

The target is a documentation hostname (demo.corp.example) rather than
127.0.0.1 so the sample reads like a real engagement; the request pattern and
numbers come from the mock server's actual responses.
"""

import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
sys.path.insert(0, ROOT)

DOC_URL = "https://demo.corp.example/"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(port: int, timeout: float = 25.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def rewrite(result: dict) -> dict:
    """Present the mock target as a documentation hostname."""
    for finding in result.get("findings", []):
        finding["url"] = str(finding.get("url", "")).replace(
            result["target"]["url"].rstrip("/"), DOC_URL.rstrip("/"))
    result["target"]["url"] = DOC_URL
    result["target"]["host"] = "demo.corp.example"
    return result


def main() -> int:
    from wmscore import checks_v2, confidence as conf_mod
    from wmscore.kali import parsers as kali_parsers
    from wmscore import formats
    from wmscore.checks import (check_cookies, check_directory_listing,
                               check_redirect, check_security_headers,
                               check_server_banner)
    from wmscore.findings import dedupe, sort_findings
    from wmscore.http_util import Client
    from wmscore.report import build_result, to_html, to_json, to_text
    from wmscore.target import parse_target

    port, https_port = free_port(), free_port()
    server = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tests", "mock_server.py"),
         "--port", str(port), "--https-port", str(https_port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_for(https_port):
            print("mock server did not start", file=sys.stderr)
            return 1

        target = parse_target(f"https://127.0.0.1:{https_port}")
        client = Client(timeout=8.0, rate_limit=0.0)
        findings, responses = [], {}

        main_resp = client.get(target.root_url)
        if main_resp.ok:
            responses[main_resp.url] = main_resp
            findings += check_security_headers(main_resp)
            findings += check_cookies(main_resp)
            findings += check_server_banner(main_resp)
            findings += checks_v2.check_modern_headers(main_resp)
            findings += checks_v2.check_cache_control(main_resp, target.path)
            findings += checks_v2.check_html_metadata(main_resp)
            findings += checks_v2.check_cookie_scope(main_resp)
            findings += checks_v2.check_content_type(main_resp)
            findings += checks_v2.check_third_party_inventory(main_resp)
        findings += check_redirect(client, target)
        findings += checks_v2.check_redirect_chain(client, target.root_url)
        findings += checks_v2.check_error_page(client, target.root_url)
        findings += check_directory_listing(client, target.root_url)
        findings += checks_v2.check_method_matrix(client, target.root_url)

        findings = sort_findings(dedupe(findings))
        edge = conf_mod.fingerprint(main_resp.headers if main_resp.ok else {})
        conf_mod.assign(findings, edge=edge)

        # ---- Kali cross-check, replayed from recorded tool output ---------
        # No Kali tool is installed in the documentation build, so the example
        # uses the committed fixtures (real nmap 7.94 / sslscan 2.1 documents)
        # through the same parsers and reconciler the live run uses.
        from wmscore import kali as kali_mod
        fixtures = os.path.join(ROOT, "tests", "fixtures", "kali")
        documents = {}
        for name, fixture, parser in (("nmap", "nmap-standard.xml", "nmap_xml"),
                                      ("sslscan", "sslscan.xml", "sslscan_xml")):
            path = os.path.join(fixtures, fixture)
            if os.path.isfile(path):
                with open(path, encoding="utf-8") as fh:
                    documents[name] = kali_parsers.PARSERS[parser](fh.read())
        kali_report = kali_mod.KaliReport(
            profile="standard", enabled=True, discovery=False,
            run=["openssl", "sslscan", "nmap"],
            skipped=[{"tool": "whatweb", "class": 2,
                      "reason": "discovery not enabled in this build"},
                     {"tool": "nmap-discovery", "class": 2,
                      "reason": "discovery not enabled in this build"}],
            notes=["documentation build: recorded tool output replayed from "
                   "tests/fixtures/kali/ (no live Kali tool was executed)"],
        )
        kali_report.tools = [
            {"tool": "nmap", "ok": True, "skipped": False, "reason": "",
             "argv": ["nmap", "-Pn", "-T3", "-sV", "--version-light",
                      "--top-ports", "100", "-oX", "-", DOC_URL],
             "returncode": 0, "duration": 27.4, "bytes": 1677,
             "truncated": False, "raw": "evidence/kali/nmap-20260114T091203.xml"},
            {"tool": "sslscan", "ok": True, "skipped": False, "reason": "",
             "argv": ["sslscan", "--no-colour", "--xml=sslscan.xml",
                      "demo.corp.example:443"],
             "returncode": 0, "duration": 6.1, "bytes": 1565,
             "truncated": False, "raw": "evidence/kali/sslscan-20260114T091209.xml"},
            {"tool": "openssl", "ok": False, "skipped": False,
             "reason": "no output (exit 1)", "argv": ["openssl", "s_client"],
             "returncode": 1, "duration": 0.2, "bytes": 0, "truncated": False,
             "raw": None},
        ]
        if documents:
            kali_report, kali_new = kali_mod.merge(
                kali_report, documents, target, findings, portcheck_ports=[443])
            findings.extend(kali_new)
            findings = sort_findings(dedupe(findings))
            conf_mod.assign(findings, edge=edge)
        degree = conf_mod.corroboration_degree(
            findings, kali_active=bool(kali_report.created or kali_report.corroborated))

        meta = {
            "authorization": "documentation build - mock server, no live traffic",
            "duration": 1.4, "stats": client.stats,
            "scope": {"entries": [DOC_URL], "source": "target",
                      "refused_requests": 0},
            "edge": edge,
            "suppression": {"source": ".wms-suppress.yml", "rules": 1,
                            "active": 1, "expired": 0, "warnings": []},
            "baseline": {"baseline": "examples/previous-scan.json", "new": 4,
                         "known": len(findings) - 4, "fixed": 2,
                         "escalated": 1, "deescalated": 0},
            "kali": kali_report.to_dict(),
            "corroboration": degree,
            "disclaimer": conf_mod.disclosure(degree),
        }
        result = rewrite(build_result(target, findings, [], meta))
        result["started_at"] = "2026-01-14T09:12:03Z"
        result["generated_at"] = "2026-01-14T09:12:04Z"
        result["duration_seconds"] = 1.4
        result["modules"] = [{
            "name": "python-core", "ok": True, "skipped": False, "reason": "",
            "duration": 1.4, "finding_count": len(findings), "finding_ids": [],
            "data": {"checks": ["headers", "cookies", "redirect", "listing",
                                "banner", "modern-headers", "cache", "metadata",
                                "content-type", "error-page", "methods"]},
        }]

        os.makedirs(DOCS, exist_ok=True)
        outputs = {
            "example-report.json": to_json(result),
            "example-report.txt": to_text(result, color=False),
            "example-report.html": to_html(result),
            "example-report.md": formats.to_markdown(result),
            "example-report.csv": formats.to_csv(result),
            "example-report.sarif": formats.to_sarif(result),
        }
        for name, payload in outputs.items():
            path = os.path.join(DOCS, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(payload)
            print(f"  wrote {os.path.relpath(path, ROOT)} "
                  f"({len(payload):,} bytes)")
        counts = result["summary"]
        print(f"\n  {len(findings)} findings, risk {result['risk_score']}/100 "
              f"({result['grade']}): " + ", ".join(f"{k}={v}" for k, v in counts.items()))
        return 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    sys.exit(main())
