"""v2 check packs: modern headers, cache, methods, redirect hygiene, metadata,
cookie scope, content type, error pages (features 18-28).

All of these stay in tier A: they are ordinary GET/HEAD/OPTIONS requests plus
header and body-signature analysis. The one that sends unusual methods
(``check_method_matrix``) is still safe because it never sends a request body.

Every finding produced here goes through ``_f()`` so it automatically carries
the v2 fields (confidence, tier) and a consistent shape.
"""

import re
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlsplit

from .findings import Finding
from .http_util import Client, Response
from .target import Target

MODULE = "python-core"
OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"


def _f(fid: str, title: str, severity: str, url: str, evidence: str,
       remediation: str, reference: str = OWASP_HEADERS, cwe: str = "CWE-693",
       cvss: Optional[float] = None, confidence: str = "firm",
       category: str = "headers", hint: str = "", tier: str = "A") -> Finding:
    return Finding(
        id=fid, title=title, severity=severity, category=category, url=url,
        evidence=evidence, remediation=remediation, reference=reference,
        module=MODULE, cwe=cwe, cvss=cvss, confidence=confidence, tier=tier,
        hint=hint,
    )


# ---------------------------------------------------------------------------
# 18. Modern header policy: COOP / COEP / CORP + CSP quality scoring
# ---------------------------------------------------------------------------
MODERN_HEADERS = [
    ("cross-origin-opener-policy", "HDR-COOP",
     "Missing Cross-Origin-Opener-Policy (COOP)",
     "low", "COOP isolates the browsing context so a hostile page cannot "
     "reach into yours through window.opener (XS-Leaks, Spectre mitigations).",
     "Cross-Origin-Opener-Policy: same-origin"),
    ("cross-origin-resource-policy", "HDR-CORP",
     "Missing Cross-Origin-Resource-Policy (CORP)",
     "low", "Without CORP your responses can be embedded cross-origin, which "
     "enables cross-site leaks and resource abuse.",
     "Cross-Origin-Resource-Policy: same-origin (or same-site)"),
    ("cross-origin-embedder-policy", "HDR-COEP",
     "Missing Cross-Origin-Embedder-Policy (COEP)",
     "info", "COEP is required for cross-origin isolation. It is only needed "
     "for pages that use SharedArrayBuffer or high-resolution timers.",
     "Cross-Origin-Embedder-Policy: require-corp (only if you need isolation)"),
]


def check_modern_headers(resp: Response) -> List[Finding]:
    out: List[Finding] = []
    if not resp.ok:
        return out
    for header, fid, title, sev, why, fix in MODERN_HEADERS:
        if resp.header(header):
            continue
        out.append(_f(fid, title, sev, resp.url,
                      f"Response {resp.status} has no '{header}'. {why}",
                      fix, cvss=3.1 if sev == "low" else 2.0))
    out.extend(_csp_quality(resp))
    return out


UNSAFE_CSP_TOKENS = (
    ("unsafe-inline", "CSP-UNSAFE-INLINE",
     "Content-Security-Policy allows 'unsafe-inline'", "low",
     "Inline scripts/styles remain executable, so an HTML injection still runs."),
    ("unsafe-eval", "CSP-UNSAFE-EVAL",
     "Content-Security-Policy allows 'unsafe-eval'", "low",
     "eval()/Function() stay available, weakening the XSS mitigation."),
    ("*", "CSP-WILDCARD",
     "Content-Security-Policy uses a * wildcard", "medium",
     "A wildcard source allows script from any host, which defeats the policy."),
    ("data:", "CSP-DATA-URI",
     "Content-Security-Policy allows data: as a source", "low",
     "data: URIs can carry executable payloads in several contexts."),
)


def _csp_quality(resp: Response) -> List[Finding]:
    csp = resp.header("content-security-policy")
    if not csp:
        return []
    out: List[Finding] = []
    active = [d.strip() for d in csp.split(";") if d.strip()]
    directives = {}
    for part in active:
        tokens = part.split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    for token, fid, title, sev, why in UNSAFE_CSP_TOKENS:
        if token in csp.lower() or token == "*" and "*" in csp.split():
            # object-src 'none' is the one place a wildcard is not the problem
            pass
        if token in csp.lower():
            out.append(_f(fid, title, sev, resp.url,
                          f"Content-Security-Policy: {csp[:300]}",
                          f"Remove {token} and use nonces, hashes or a strict "
                          f"allow-list. Deploy with 'Content-Security-Policy-Report-Only' "
                          f"first to find what breaks.", cwe="CWE-693", cvss=4.3))
    if "frame-ancestors" not in directives:
        out.append(_f("CSP-NO-FRAME-ANCESTORS", "CSP does not set frame-ancestors",
                      "low", resp.url,
                      "The policy has no frame-ancestors directive, so framing "
                      "protection relies on X-Frame-Options alone.",
                      "Add frame-ancestors 'none' (or 'self') to the CSP.",
                      cwe="CWE-1021", cvss=3.7))
    if not any(d in directives for d in ("report-uri", "report-to")):
        out.append(_f("CSP-NO-REPORTING", "CSP has no report-uri/report-to endpoint",
                      "info", resp.url,
                      "Violations are invisible: you cannot find what a stricter "
                      "policy would break.",
                      "Add report-to (or report-uri) pointing at a collector you own.",
                      cvss=2.0))
    if "object-src" not in directives:
        out.append(_f("CSP-NO-OBJECT-SRC", "CSP does not restrict object-src",
                      "info", resp.url,
                      "Legacy plugin content (<object>, <embed>) is unrestricted.",
                      "Add object-src 'none'.", cvss=2.0))
    return out


# ---------------------------------------------------------------------------
# 19. Cache-control auditing
# ---------------------------------------------------------------------------
CACHE_PRIVATE_HINTS = ("login", "account", "admin", "dashboard", "profile",
                       "settings", "checkout", "cart", "user", "session")


def check_cache_control(resp: Response, path: str = "/") -> List[Finding]:
    out: List[Finding] = []
    if not resp.ok:
        return out
    cache = resp.header("cache-control").lower()
    sensitive_path = any(h in path.lower() for h in CACHE_PRIVATE_HINTS)
    is_authenticated = bool(resp.header("www-authenticate") or
                            resp.header_values("set-cookie")) or sensitive_path

    if is_authenticated and not cache:
        out.append(_f("CACHE-NO-CONTROL",
                      "Authenticated-looking response has no Cache-Control",
                      "low", resp.url,
                      f"{path} returns set-cookie/auth content with no Cache-Control, "
                      f"so a shared proxy may cache it.",
                      "Send Cache-Control: no-store (or private, max-age=0) on "
                      "authenticated responses.", cwe="CWE-525", cvss=4.3,
                      category="cache"))
    elif is_authenticated and ("public" in cache or "s-maxage" in cache):
        out.append(_f("CACHE-PUBLIC-SENSITIVE",
                      "Authenticated-looking response is cacheable by shared caches",
                      "medium", resp.url,
                      f"Cache-Control: {cache}",
                      "Use 'private, no-store' for anything user-specific; "
                      "'public'/'s-maxage' lets a CDN store one user's page.",
                      cwe="CWE-525", cvss=5.3, category="cache"))

    vary = resp.header("vary").lower()
    if resp.header("content-encoding") and "accept-encoding" not in vary:
        out.append(_f("CACHE-VARY-ENCODING",
                      "Compressed response does not Vary on Accept-Encoding",
                      "low", resp.url,
                      "Content-Encoding present but Vary lacks Accept-Encoding: a "
                      "proxy can serve gzip bytes to a client that cannot decode them.",
                      "Add Vary: Accept-Encoding (most servers do this automatically).",
                      cwe="CWE-525", cvss=3.1, category="cache"))
    if resp.header("access-control-allow-origin") and "origin" not in vary:
        out.append(_f("CACHE-VARY-ORIGIN",
                      "CORS response does not Vary on Origin",
                      "low", resp.url,
                      "A dynamic Access-Control-Allow-Origin without Vary: Origin can "
                      "be cached and replayed to another origin.",
                      "Add Vary: Origin to every CORS response.",
                      cwe="CWE-525", cvss=3.1, category="cache"))
    return out


# ---------------------------------------------------------------------------
# 20. HTTP method matrix (no request bodies ever)
# ---------------------------------------------------------------------------
DANGEROUS_METHODS = {
    "PUT": ("METHOD-PUT", "high", "PUT is accepted", "CWE-650", 7.5),
    "DELETE": ("METHOD-DELETE", "high", "DELETE is accepted", "CWE-650", 7.5),
    "PATCH": ("METHOD-PATCH", "medium", "PATCH is accepted", "CWE-650", 5.3),
}


def check_method_matrix(client: Client, root: str) -> List[Finding]:
    """Ask the server which methods it implements - without changing anything.

    OPTIONS and TRACE are safe by definition. PUT/DELETE/PATCH are sent with
    *no body* and *no authentication*; a 405/501 (or a 401/403) proves they are
    not openly usable, which is the normal, healthy answer.
    """
    out: List[Finding] = []
    opts = client.request("OPTIONS", root, read_body=False)
    if opts.ok:
        allow_header = opts.header("allow")
        cors_header = opts.header("access-control-allow-methods")
        allow = (allow_header + "," + cors_header).upper() if (allow_header or cors_header) else ""
        methods = {m.strip() for m in allow.split(",") if m.strip()}
        source = []
        if allow_header:
            source.append(f"Allow: {allow_header}")
        if cors_header:
            source.append(f"Access-Control-Allow-Methods: {cors_header}")
        evidence_line = "OPTIONS returned " + " / ".join(source) if source else \
            "OPTIONS returned no Allow or Access-Control-Allow-Methods header"
        for method, (fid, sev, label, cwe, cvss) in DANGEROUS_METHODS.items():
            if method in methods:
                out.append(_f(fid, f"Server advertises {method} in Allow",
                              sev, root,
                              evidence_line,
                              f"Only advertise methods the API needs; require "
                              f"authentication for {method}. Confirm manually before "
                              f"treating this as writable.", cwe=cwe, cvss=cvss,
                              confidence="tentative", tier="B",
                              hint="advertised, not proven - advertising does not "
                                   "mean the method is accepted",
                              category="methods"))
        if "TRACE" in methods:
            out.append(_f("METHOD-TRACE-ALLOWED", "TRACE is advertised (Cross-Site Tracing risk)",
                          "low", root, evidence_line,
                          "Disable TRACE (Apache: TraceEnable off, nginx: no equivalent needed).",
                          cwe="CWE-693", cvss=3.7, category="methods", tier="B",
                          confidence="tentative", hint="advertised in Allow only"))

    trace = client.request("TRACE", root, read_body=False)
    if trace.ok and trace.status == 200 and trace.header("content-type").startswith("message/http"):
        out.append(_f("METHOD-TRACE-ENABLED", "TRACE echoes the request (Cross-Site Tracing)",
                      "medium", root, "TRACE answered 200 with message/http",
                      "Disable TRACE on the server.", cwe="CWE-693", cvss=5.3,
                      category="methods", tier="B"))
    return out


# ---------------------------------------------------------------------------
# 21. Redirect-chain hygiene
# ---------------------------------------------------------------------------
PRIVATE_IP = re.compile(
    r"^https?://(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|"
    r"\[?::1\]?|0\.0\.0\.0|localhost)", re.I)


def check_redirect_chain(client: Client, start_url: str, max_hops: int = 6) -> List[Finding]:
    out: List[Finding] = []
    url = start_url
    seen = set()
    chain = [url]
    for _ in range(max_hops):
        if url in seen:
            out.append(_f("REDIRECT-LOOP", "Redirect loop detected", "medium", url,
                          f"Chain: {' -> '.join(chain)}",
                          "Fix the redirect rules so each URL resolves in one hop.",
                          cwe="CWE-835", cvss=5.3, category="redirects"))
            return out
        seen.add(url)
        resp = client.get(url, follow_redirects=False, read_body=False)
        if not resp.ok or resp.status not in (301, 302, 303, 307, 308):
            break
        location = resp.header("location")
        if not location:
            break
        nxt = urljoin(url, location)
        chain.append(nxt)

        if url.startswith("https://") and nxt.startswith("http://"):
            out.append(_f("REDIRECT-DOWNGRADE",
                          "HTTPS redirects down to plain HTTP", "high", url,
                          f"{url} -> {nxt}",
                          "Never redirect from HTTPS to HTTP: the follow-up request "
                          "and its cookies travel in clear text.",
                          cwe="CWE-319", cvss=7.4, category="redirects"))
        if PRIVATE_IP.match(nxt):
            out.append(_f("REDIRECT-PRIVATE-TARGET",
                          "Redirect points at a private or loopback address", "medium", url,
                          f"{url} -> {nxt}",
                          "A redirect into RFC1918/loopback is an SSRF smell: a proxy "
                          "following it may reach internal services. Audit the "
                          "redirect target allow-list.",
                          reference="https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
                          cwe="CWE-601", cvss=6.1, category="redirects",
                          confidence="tentative",
                          hint="classic open-redirect-to-metadata pattern - confirm "
                               "the parameter is user-controlled"))
        if urlsplit(nxt).hostname != urlsplit(start_url).hostname:
            out.append(_f("REDIRECT-OFFHOST",
                          "Redirect leaves the original host", "info", url,
                          f"{url} -> {nxt}",
                          "Expected for login/SSO flows; otherwise keep redirects on "
                          "the same host. Validate the allow-list.",
                          cwe="CWE-601", cvss=3.1, category="redirects",
                          confidence="tentative", hint="informational: off-host "
                          "redirects are normal for SSO"))
            break
        url = nxt
    return out


# ---------------------------------------------------------------------------
# 22. HTML metadata hygiene
# ---------------------------------------------------------------------------
def check_html_metadata(resp: Response) -> List[Finding]:
    from .checks import looks_like_directory_listing  # local import: no cycle
    out: List[Finding] = []
    if not resp.ok or not resp.body or looks_like_directory_listing(resp):
        return out
    ctype = resp.header("content-type")
    if "html" not in ctype and b"<html" not in resp.body[:2048].lower():
        return out
    body = resp.text()
    host = urlsplit(resp.url).hostname or ""

    # third-party scripts without Subresource Integrity
    for match in re.finditer(r"<script[^>]+src=[\"'](https?://[^\"']+)[\"'][^>]*>", body, re.I):
        tag, src = match.group(0), match.group(1)
        src_host = urlsplit(src).hostname or ""
        if src_host and src_host != host and "integrity=" not in tag.lower():
            out.append(_f("META-NO-SRI", "Third-party script loaded without Subresource Integrity",
                          "medium", resp.url, f"<script src={src}>",
                          "Add integrity=\"sha384-…\" and crossorigin=\"anonymous\", or "
                          "self-host the library.",
                          reference="https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
                          cwe="CWE-353", cvss=5.3, category="metadata",
                          confidence="firm"))

    if "http://" in body and resp.url.startswith("https://"):
        mixed = re.findall(r"(?:src|href)=[\"'](http://[^\"']+)[\"']", body, re.I)
        if mixed:
            out.append(_f("META-MIXED-CONTENT", "Page loads resources over plain HTTP",
                          "medium", resp.url, f"{len(mixed)} http:// resource(s), e.g. {mixed[0]}",
                          "Serve every subresource over HTTPS; add "
                          "'upgrade-insecure-requests' to the CSP as a stop-gap.",
                          cwe="CWE-319", cvss=5.3, category="metadata"))

    blank = re.findall(r"<a[^>]+target=[\"']_blank[\"'][^>]*>", body, re.I)
    unsafe = [t for t in blank if "noopener" not in t.lower() and "noreferrer" not in t.lower()]
    if unsafe:
        out.append(_f("META-NOOPENER", "target=_blank without rel=noopener",
                      "low", resp.url, f"{len(unsafe)} link(s), e.g. {unsafe[0][:120]}",
                      "Add rel=\"noopener noreferrer\" (modern browsers default to "
                      "noopener, legacy ones do not).",
                      cwe="CWE-1022", cvss=3.1, category="metadata"))

    if resp.header("x-xss-protection"):
        out.append(_f("META-XSS-PROTECTION", "Deprecated X-XSS-Protection header present",
                      "info", resp.url, f"X-XSS-Protection: {resp.header('x-xss-protection')}",
                      "Remove it: the legacy auditor is gone from browsers and "
                      "'1; mode=block' can introduce bugs. Use CSP instead.",
                      cwe="CWE-693", cvss=2.0, category="metadata"))

    metas = re.findall(r"<meta[^>]+http-equiv=[\"']([^\"']+)[\"'][^>]*>", body, re.I)
    if any(m.lower() in ("content-security-policy", "refresh") for m in metas):
        out.append(_f("META-HTTP-EQUIV", "Security policy set through <meta http-equiv>",
                      "low", resp.url, f"meta http-equiv: {', '.join(metas[:4])}",
                      "Send policies as real HTTP headers: meta tags cannot set "
                      "frame-ancestors, HSTS or cookies.",
                      cwe="CWE-693", cvss=3.1, category="metadata"))
    return out


# ---------------------------------------------------------------------------
# 23. robots.txt vs reality
# ---------------------------------------------------------------------------
def check_robots_reality(client: Client, root: str, robots_text: str) -> List[Finding]:
    """Do the paths robots.txt hides actually exist? (existence check only)"""
    out: List[Finding] = []
    if not robots_text:
        return out
    paths: List[str] = []
    for line in robots_text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.lower().startswith(("disallow:", "allow:")):
            value = line.split(":", 1)[1].strip()
            if value and value != "/" and "*" not in value and not value.endswith("$"):
                paths.append(value)
    for path in paths[:12]:                      # bounded probing
        url = urljoin(root, path)
        resp = client.get(url, follow_redirects=False, read_body=False)
        if resp.ok and resp.status in (200, 401, 403):
            hidden = resp.status != 200
            out.append(_f("ROBOTS-PATH-EXISTS",
                          "robots.txt hides a path that exists", "low", url,
                          f"{path} returns HTTP {resp.status} "
                          f"({'exists but protected' if hidden else 'publicly reachable'})",
                          "robots.txt is public: assume every listed path is known to "
                          "attackers. Rely on authentication, and stop listing internal "
                          "paths.", cwe="CWE-538", cvss=3.7, category="exposure",
                          confidence="certain"))
    return out


# ---------------------------------------------------------------------------
# 24. Cookie scope and entropy
# ---------------------------------------------------------------------------
def check_cookie_scope(resp: Response) -> List[Finding]:
    out: List[Finding] = []
    if not resp.ok:
        return out
    host = urlsplit(resp.url).hostname or ""
    for raw in resp.header_values("set-cookie"):
        first, _, rest = raw.partition(";")
        name = first.split("=", 1)[0].strip()
        value = first.split("=", 1)[1].strip() if "=" in first else ""
        attrs = {a.strip().split("=")[0].lower(): a.strip() for a in rest.split(";") if a.strip()}
        domain = ""
        if "domain" in attrs:
            domain = attrs["domain"].split("=", 1)[1].strip().lstrip(".").lower()
        if domain and host.endswith(domain) and domain != host and domain.count(".") <= 1:
            out.append(_f("COOKIE-BROAD-DOMAIN",
                          "Cookie is scoped to a parent domain", "low", resp.url,
                          f"{name}: Domain={domain} while the host is {host}",
                          "Scope cookies to the exact host where possible; a parent-domain "
                          "cookie is readable by every subdomain, including a takeover-able "
                          "or third-party one.", cwe="CWE-1275", cvss=4.3, category="cookies"))
        if name.startswith("__Host-") and ("domain" in attrs or "path" in attrs and
                                          attrs["path"].split("=", 1)[1].strip() != "/"):
            out.append(_f("COOKIE-HOST-PREFIX-MISUSE",
                          "__Host- cookie violates its own rules", "low", resp.url,
                          f"{name} must have no Domain and Path=/",
                          "Fix the attributes or drop the prefix.",
                          cwe="CWE-1275", cvss=3.1, category="cookies"))
        if name.startswith("__Secure-") and "secure" not in attrs:
            out.append(_f("COOKIE-SECURE-PREFIX-MISUSE",
                          "__Secure- cookie is not marked Secure", "medium", resp.url,
                          f"{name} without Secure", "Add Secure or drop the prefix.",
                          cwe="CWE-614", cvss=5.3, category="cookies"))
        if "samesite=none" in rest.lower() and "secure" not in attrs:
            out.append(_f("COOKIE-SAMESITE-NONE-INSECURE",
                          "SameSite=None without Secure", "high", resp.url,
                          f"{name}: SameSite=None but no Secure",
                          "SameSite=None requires Secure; browsers will drop the cookie.",
                          cwe="CWE-614", cvss=7.4, category="cookies"))
        entropy = _shannon(value)
        if value and len(value) >= 8 and entropy < 2.6 and _looks_like_session(name):
            out.append(_f("COOKIE-LOW-ENTROPY", "Session cookie looks weakly random",
                          "medium", resp.url,
                          f"{name}: {len(value)} chars, entropy {entropy:.2f} bits/char",
                          "Use a CSPRNG (>=128 bits) for session identifiers.",
                          cwe="CWE-330", cvss=5.3, category="cookies",
                          confidence="tentative",
                          hint="heuristic: short/numeric session ids are often guessable"))
    return out


def _shannon(text: str) -> float:
    import math
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _looks_like_session(name: str) -> bool:
    return any(k in name.lower() for k in ("sess", "sid", "auth", "token", "jwt", "login"))


# ---------------------------------------------------------------------------
# 25. Content-type and charset correctness
# ---------------------------------------------------------------------------
def check_content_type(resp: Response) -> List[Finding]:
    out: List[Finding] = []
    if not resp.ok:
        return out
    ctype = resp.header("content-type")
    body_head = resp.body[:1024].lower() if resp.body else b""
    if not ctype:
        out.append(_f("CTYPE-MISSING", "Response has no Content-Type header", "low",
                      resp.url, "Relying on sniffing lets a browser interpret the body "
                      "as a different type.", "Always send an explicit Content-Type.",
                      cwe="CWE-436", cvss=3.7, category="content"))
        return out
    if "html" in ctype and "charset" not in ctype.lower() and b"<html" in body_head:
        out.append(_f("CTYPE-NO-CHARSET", "HTML response declares no charset", "low",
                      resp.url, f"Content-Type: {ctype}",
                      "Send 'text/html; charset=utf-8' to avoid encoding-based XSS.",
                      cwe="CWE-436", cvss=3.7, category="content"))
    if "text/html" in ctype and (b"<html" not in body_head and b"<!doctype" not in body_head):
        out.append(_f("CTYPE-HTML-MISMATCH", "Content-Type says HTML but the body is not",
                      "low", resp.url, f"Content-Type: {ctype}",
                      "Match the declared type to the actual body, otherwise browsers and "
                      "proxies disagree about how to render it.",
                      cwe="CWE-436", cvss=3.1, category="content",
                      confidence="tentative", hint="only the first 1 KiB was inspected"))
    if ctype.lower().startswith("application/javascript") is False and \
            resp.url.endswith(".js") and "javascript" not in ctype.lower():
        out.append(_f("CTYPE-JS-WRONG", "JavaScript file served with a non-JS content type",
                      "low", resp.url, f"Content-Type: {ctype}",
                      "Serve .js as text/javascript; some CDNs and CSP "
                      "require strict MIME types.",
                      cwe="CWE-436", cvss=3.1, category="content"))
    return out


# ---------------------------------------------------------------------------
# 26. Error-page information disclosure (404 / 500 templates)
# ---------------------------------------------------------------------------
ERROR_SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\)"), "ERROR-PY-TRACEBACK",
     "Python traceback exposed", "high", "Disable debug mode (Django DEBUG=False, "
     "Flask app.debug=False) and return a generic error page."),
    (re.compile(r"<b>(Fatal error|Warning|Parse error)</b>.*on line \d+", re.I),
     "ERROR-PHP-DISCLOSURE", "PHP error with file path exposed", "medium",
     "Set display_errors=Off and log_errors=On."),
    (re.compile(r"at [\w.$]+ \([\w./-]+\.js:\d+:\d+\)"), "ERROR-JS-STACKTRACE",
     "JavaScript stack trace with source paths", "low",
     "Serve a generic error page; keep stack traces in server logs."),
    (re.compile(r"(java\.lang\.|org\.springframework\.|javax\.servlet\.)"), "ERROR-JAVA-STACKTRACE",
     "Java stack trace exposed", "high",
     "Disable server error details (server.error.include-stacktrace=never)."),
    (re.compile(r"Microsoft OLE DB Provider|System\.Data\.SqlClient|SQLSTATE\["),
     "ERROR-DB-DISCLOSURE", "Database error details exposed", "high",
     "Catch database errors and return a generic message."),
    (re.compile(r"Server at [\w.-]+ Port \d+"), "ERROR-SERVER-BANNER",
     "Default error page reveals server and port", "low",
     "Customise error pages; keep version details out of them."),
    (re.compile(r"<address>Apache/[\d.]+ .* Server at", re.I), "ERROR-APACHE-DEFAULT",
     "Default Apache error page (version disclosure)", "low",
     "Set ServerTokens Prod, ServerSignature Off and add a custom ErrorDocument."),
]


def check_error_page(client: Client, root: str) -> List[Finding]:
    """Ask for a path that cannot exist and inspect the error template."""
    out: List[Finding] = []
    probe = urljoin(root, "wms-nonexistent-" + "9f3c1a" * 4)
    resp = client.get(probe)
    if not resp.ok:
        return out
    body = resp.text()
    for pattern, fid, title, sev, fix in ERROR_SIGNATURES:
        if pattern.search(body):
            match = pattern.search(body)
            excerpt = body[max(0, match.start() - 40): match.end() + 80].replace("\n", " ")
            out.append(_f(fid, title, sev, probe,
                          f"HTTP {resp.status} error page contains {excerpt[:180]!r}",
                          fix, cwe="CWE-209", cvss=5.3 if sev == "high" else 3.7,
                          category="errors"))
    return out


# ---------------------------------------------------------------------------
# 27. Third-party inventory (needs no reputation service)
# ---------------------------------------------------------------------------
def check_third_party_inventory(resp: Response) -> List[Finding]:
    out: List[Finding] = []
    if not resp.ok or not resp.body:
        return out
    host = urlsplit(resp.url).hostname or ""
    body = resp.text()
    origins = {}
    for match in re.finditer(r"(?:src|href)=[\"'](?P<url>https?://[^\"'/]+)", body, re.I):
        origin = match.group("url")
        ohost = urlsplit(origin).hostname or ""
        if ohost and ohost != host:
            origins[origin] = origins.get(origin, 0) + 1
    if not origins:
        return out
    ranked = sorted(origins.items(), key=lambda kv: (-kv[1], kv[0]))
    summary = ", ".join(f"{o} ({n})" for o, n in ranked[:6])
    out.append(_f("META-THIRD-PARTIES",
                  f"Page depends on {len(origins)} third-party origin(s)", "info",
                  resp.url, summary,
                  "Every external origin is a trust and availability dependency: "
                  "keep an inventory, prefer self-hosting and add SRI.",
                  cwe="CWE-829", cvss=2.0, category="metadata",
                  confidence="certain"))
    return out
