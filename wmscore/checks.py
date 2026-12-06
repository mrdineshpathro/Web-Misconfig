"""Python-native checks.

These run without any external toolchain so the scanner is always useful, and
they cross-check the results reported by the PowerShell module (same header
logic, different implementation).

All checks are passive: they look at status codes and headers of ordinary,
non-destructive GET requests.
"""

import re
from typing import List
from urllib.parse import urljoin

from .findings import Finding
from .http_util import Client, Response
from .target import Target

MODULE = "python-core"

# ---------------------------------------------------------------------------
# 1. Missing security headers
# ---------------------------------------------------------------------------
SECURITY_HEADERS = [
    {
        "header": "content-security-policy",
        "id": "HDR-CSP",
        "title": "Missing Content-Security-Policy header",
        "severity": "medium",
        "why": "No CSP means the browser will execute any injected script, "
               "turning XSS into full account takeover.",
        "fix": "Send a Content-Security-Policy such as "
               "default-src 'self'; object-src 'none'; base-uri 'self'; "
               "frame-ancestors 'none'. Deploy in report-only mode first.",
        "ref": "https://owasp.org/www-project-secure-headers/#content-security-policy",
        "cwe": "CWE-693",
        "cvss": 5.3,
    },
    {
        "header": "strict-transport-security",
        "id": "HDR-HSTS",
        "title": "Missing Strict-Transport-Security (HSTS) header",
        "severity": "medium",
        "why": "Without HSTS the first request can be downgraded to plain HTTP "
               "and the session hijacked by a network attacker.",
        "fix": "Send Strict-Transport-Security: max-age=31536000; "
               "includeSubDomains; preload on every HTTPS response.",
        "ref": "https://owasp.org/www-project-secure-headers/#strict-transport-security",
        "cwe": "CWE-319",
        "cvss": 4.8,
    },
    {
        "header": "x-frame-options",
        "id": "HDR-XFO",
        "title": "Missing X-Frame-Options header",
        "severity": "low",
        "why": "The page can be framed by a third party, enabling clickjacking.",
        "fix": "Send X-Frame-Options: DENY (or SAMEORIGIN), and keep "
               "CSP frame-ancestors as the modern equivalent.",
        "ref": "https://owasp.org/www-project-secure-headers/#x-frame-options",
        "cwe": "CWE-1021",
        "cvss": 4.3,
    },
    {
        "header": "x-content-type-options",
        "id": "HDR-XCTO",
        "title": "Missing X-Content-Type-Options: nosniff",
        "severity": "low",
        "why": "Browsers may MIME-sniff responses, so an uploaded text file can "
               "be executed as script.",
        "fix": "Send X-Content-Type-Options: nosniff.",
        "ref": "https://owasp.org/www-project-secure-headers/#x-content-type-options",
        "cwe": "CWE-693",
        "cvss": 3.7,
    },
    {
        "header": "referrer-policy",
        "id": "HDR-REFERRER",
        "title": "Missing Referrer-Policy header",
        "severity": "low",
        "why": "Full URLs (including tokens in query strings) leak to third "
               "parties through the Referer header.",
        "fix": "Send Referrer-Policy: strict-origin-when-cross-origin.",
        "ref": "https://owasp.org/www-project-secure-headers/#referrer-policy",
        "cwe": "CWE-200",
        "cvss": 3.1,
    },
    {
        "header": "permissions-policy",
        "id": "HDR-PERMISSIONS",
        "title": "Missing Permissions-Policy header",
        "severity": "info",
        "why": "Powerful browser features (camera, geolocation, microphone) "
               "stay available to embedded content.",
        "fix": "Send Permissions-Policy: geolocation=(), microphone=(), "
               "camera=(), payment=().",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
        "cwe": "CWE-693",
        "cvss": 2.0,
    },
]


def check_security_headers(resp: Response) -> List[Finding]:
    findings = []
    if not resp.ok:
        return findings
    for spec in SECURITY_HEADERS:
        value = resp.header(spec["header"])
        if spec["header"] == "x-frame-options" and not value:
            # CSP frame-ancestors is an accepted substitute.
            if "frame-ancestors" in resp.header("content-security-policy"):
                continue
        if value:
            continue
        if spec["header"] == "strict-transport-security" and not resp.url.startswith("https"):
            continue
        findings.append(Finding(
            id=spec["id"], title=spec["title"], severity=spec["severity"],
            category="headers", url=resp.url,
            evidence=f"Response {resp.status} has no '{spec['header']}' header. "
                     f"{spec['why']}",
            remediation=spec["fix"], reference=spec["ref"],
            module=MODULE, cwe=spec["cwe"], cvss=spec["cvss"],
        ))
    # Weak-ish CSP values worth flagging.
    csp = resp.header("content-security-policy")
    if csp and ("unsafe-inline" in csp or "unsafe-eval" in csp):
        findings.append(Finding(
            id="HDR-CSP-WEAK", title="Content-Security-Policy allows unsafe-inline/unsafe-eval",
            severity="low", category="headers", url=resp.url,
            evidence=f"Content-Security-Policy: {csp[:400]}",
            remediation="Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes.",
            reference="https://content-security-policy.com/unsafe-inline/",
            module=MODULE, cwe="CWE-693", cvss=3.7,
        ))
    hsts = resp.header("strict-transport-security")
    if hsts:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if m and int(m.group(1)) < 15552000:  # < 180 days
            findings.append(Finding(
                id="HDR-HSTS-SHORT", title="HSTS max-age is shorter than 6 months",
                severity="low", category="headers", url=resp.url,
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation="Use max-age=31536000; includeSubDomains; preload.",
                reference="https://hstspreload.org/", module=MODULE,
                cwe="CWE-319", cvss=3.1,
            ))
    return findings


# ---------------------------------------------------------------------------
# 4. Insecure cookie flags
# ---------------------------------------------------------------------------
def check_cookies(resp: Response) -> List[Finding]:
    findings = []
    if not resp.ok:
        return findings
    for raw_cookie in resp.header_values("set-cookie"):
        name = raw_cookie.split("=", 1)[0].strip() or "(unnamed)"
        lowered = raw_cookie.lower()
        attrs = {a.strip().split("=")[0] for a in lowered.split(";")[1:]}
        is_secure_context = resp.url.startswith("https")

        if is_secure_context and "secure" not in attrs:
            findings.append(_cookie_finding(
                "COOKIE-NO-SECURE", "high", resp.url,
                f"Cookie '{name}' is set over HTTPS without the Secure flag.",
                f"Set-Cookie: {raw_cookie[:300]}",
                "Add the Secure attribute so the cookie is never sent over plain HTTP.",
                "CWE-614"))
        if "httponly" not in attrs:
            findings.append(_cookie_finding(
                "COOKIE-NO-HTTPONLY", "medium", resp.url,
                f"Cookie '{name}' is readable from JavaScript (no HttpOnly).",
                f"Set-Cookie: {raw_cookie[:300]}",
                "Add HttpOnly so XSS cannot steal the session cookie.",
                "CWE-1004"))
        if "samesite" not in attrs:
            findings.append(_cookie_finding(
                "COOKIE-NO-SAMESITE", "medium", resp.url,
                f"Cookie '{name}' has no SameSite attribute.",
                f"Set-Cookie: {raw_cookie[:300]}",
                "Add SameSite=Lax (or Strict) to limit cross-site sending.",
                "CWE-1275"))
        elif "samesite=none" in lowered and "secure" not in attrs:
            findings.append(_cookie_finding(
                "COOKIE-SAMESITE-NONE-INSECURE", "high", resp.url,
                f"Cookie '{name}' uses SameSite=None without Secure.",
                f"Set-Cookie: {raw_cookie[:300]}",
                "SameSite=None requires Secure; browsers will drop it otherwise.",
                "CWE-614"))
    return findings


def _cookie_finding(fid, sev, url, title, evidence, fix, cwe) -> Finding:
    return Finding(
        id=fid, title=title, severity=sev, category="cookies", url=url,
        evidence=evidence, remediation=fix,
        reference="https://owasp.org/www-answer/owasp-top-10-2021/",
        module=MODULE, cwe=cwe, cvss=6.1 if sev == "high" else 4.3,
    )


# ---------------------------------------------------------------------------
# 8. HTTP -> HTTPS redirect
# ---------------------------------------------------------------------------
def check_redirect(client: Client, target: Target) -> List[Finding]:
    findings = []
    http_url = target.sibling_urls[0]
    if not http_url.startswith("http://"):
        return findings
    resp = client.get(http_url, follow_redirects=False, read_body=False)
    if not resp.ok:
        findings.append(Finding(
            id="REDIRECT-STATE", title="HTTP endpoint did not respond (no redirect test)",
            severity="info", category="headers", url=http_url,
            evidence=f"Request failed: {resp.error}",
            remediation="Confirm whether port 80 is closed (good) or filtered.",
            module=MODULE,
        ))
        return findings
    location = resp.header("location")
    if resp.status in (301, 302, 307, 308) and location.lower().startswith("https://"):
        if resp.status in (301, 308):
            return findings  # permanent redirect: good
        findings.append(Finding(
            id="REDIRECT-TEMPORARY", title="HTTP to HTTPS redirect is temporary, not permanent",
            severity="low", category="headers", url=http_url,
            evidence=f"HTTP {resp.status} -> {location}",
            remediation="Use 301 Moved Permanently so caches remember the HTTPS URL.",
            module=MODULE, cwe="CWE-319", cvss=3.1,
        ))
        return findings
    if resp.status in (301, 302, 307, 308):
        findings.append(Finding(
            id="REDIRECT-NOT-HTTPS", title="HTTP redirects to a non-HTTPS destination",
            severity="high", category="headers", url=http_url,
            evidence=f"HTTP {resp.status} -> {location}",
            remediation="Redirect every HTTP URL to the https:// equivalent.",
            module=MODULE, cwe="CWE-319", cvss=7.4,
        ))
        return findings
    findings.append(Finding(
        id="REDIRECT-MISSING", title="HTTP is served without redirecting to HTTPS",
        severity="high", category="headers", url=http_url,
        evidence=f"GET {http_url} returned {resp.status} directly over plain HTTP "
                 f"(no Location header).",
        remediation="Redirect all plain-HTTP traffic to HTTPS with a 301, and "
                    "enable HSTS so browsers never try HTTP again.",
        reference="https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        module=MODULE, cwe="CWE-319", cvss=7.4,
    ))
    return findings


# ---------------------------------------------------------------------------
# 7. Verbose server banner (python fallback / cross-check for c++ timing + ps)
# ---------------------------------------------------------------------------
BANNER_RE = re.compile(
    r"(apache/?\d+\.\d+(\.\d+)?|nginx/?\d+\.\d+(\.\d+)?|iis/\d+\.\d+|"
    r"openssl/\d+\.\d+|php/\d+\.\d+(\.\d+)?|tomcat/\d+\.\d+|"
    r"jetty\(?[\d.]+|express|gunicorn/[\d.]+|werkzeug/[\d.]+|"
    r"microsoft-iis/[\d.]+)", re.I)


def check_server_banner(resp: Response) -> List[Finding]:
    findings = []
    if not resp.ok:
        return findings
    for hname in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = resp.header(hname)
        if value and BANNER_RE.search(value):
            findings.append(Finding(
                id=f"BANNER-{hname.upper()}", title=f"Verbose {hname} header reveals software version",
                severity="low", category="banner", url=resp.url,
                evidence=f"{hname}: {value}",
                remediation="Suppress version details: Apache ServerTokens Prod / "
                            "ServerSignature Off, nginx server_tokens off, "
                            "and remove X-Powered-By.",
                reference="https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration",
                module=MODULE, cwe="CWE-200", cvss=5.3,
            ))
    return findings


# ---------------------------------------------------------------------------
# 3. Directory listing detection (body based)
# ---------------------------------------------------------------------------
LISTING_SIGNATURES = [
    ("Apache", re.compile(r"<title>\s*Index of /", re.I)),
    ("nginx", re.compile(r"<title>\s*Index of /", re.I)),
    ("IIS", re.compile(r"<title>\s*.*?- /</title>", re.I)),
    ("Generic", re.compile(r"<h1>\s*Index of /", re.I)),
    ("lighttpd", re.compile(r"<title>\s*Index of /", re.I)),
]
LISTING_MARKERS = ("parent directory", "[to parent directory]", "directory listing for")


def looks_like_directory_listing(resp: Response) -> str:
    """Return the detected server family, or '' when it is not a listing."""
    if not resp.ok or resp.status != 200 or not resp.body:
        return ""
    body = resp.text()[:20000]
    low = body.lower()
    for name, rx in LISTING_SIGNATURES:
        if rx.search(body):
            if any(m in low for m in LISTING_MARKERS) or 'href="' in low:
                return name
    if "directory listing for" in low and 'href="' in low:
        return "Generic"
    return ""


def check_directory_listing(client: Client, url: str) -> List[Finding]:
    findings = []
    for probe in ("", "images/", "uploads/", "assets/", "static/", "backup/", "files/"):
        probe_url = urljoin(url, probe)
        resp = client.get(probe_url, follow_redirects=True)
        if not resp.ok:
            continue
        family = looks_like_directory_listing(resp)
        if family:
            findings.append(Finding(
                id="DIR-LISTING", title="Directory listing is enabled",
                severity="medium", category="exposure", url=probe_url,
                evidence=f"{family} auto-index page returned HTTP 200 and lists files "
                         f"(signature: 'Index of /').",
                remediation="Disable auto-indexing: nginx 'autoindex off;', Apache "
                            "'Options -Indexes', IIS 'Directory Browsing: disabled'.",
                reference="https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration",
                module=MODULE, cwe="CWE-548", cvss=5.3,
            ))
            break  # one finding per target is enough
    return findings
