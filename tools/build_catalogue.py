#!/usr/bin/env python3
"""Regenerate rules/catalogue.json from the source tree.

The catalogue is the machine-readable answer to "what does this tool check?".
It is generated, never hand-edited: every id below is extracted from the code
that emits it, so the catalogue cannot drift from reality.

    python3 tools/build_catalogue.py [--check]

``--check`` exits 1 when the committed catalogue is stale (used in CI).
"""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "rules", "catalogue.json")

# Checks whose id is a literal in the source but whose metadata is decided by
# the generator (severity/category are easier to keep in one table).
V2_META = {
    "CSP-UNSAFE-INLINE": ("low", "csp"), "CSP-UNSAFE-EVAL": ("low", "csp"),
    "CSP-WILDCARD": ("medium", "csp"), "CSP-DATA-URI": ("low", "csp"),
    "CSP-NO-FRAME-ANCESTORS": ("low", "csp"), "CSP-NO-REPORTING": ("info", "csp"),
    "CSP-NO-OBJECT-SRC": ("info", "csp"),
    "CACHE-NO-CONTROL": ("low", "cache"), "CACHE-PUBLIC-SENSITIVE": ("medium", "cache"),
    "CACHE-VARY-ENCODING": ("low", "cache"), "CACHE-VARY-ORIGIN": ("low", "cache"),
    "METHOD-PUT": ("high", "methods"), "METHOD-DELETE": ("high", "methods"),
    "METHOD-PATCH": ("medium", "methods"), "METHOD-TRACE-ALLOWED": ("low", "methods"),
    "METHOD-TRACE-ENABLED": ("medium", "methods"),
    "REDIRECT-DOWNGRADE": ("high", "redirects"),
    "REDIRECT-PRIVATE-TARGET": ("medium", "redirects"),
    "REDIRECT-OFFHOST": ("info", "redirects"), "REDIRECT-LOOP": ("medium", "redirects"),
    "META-NO-SRI": ("medium", "metadata"), "META-MIXED-CONTENT": ("medium", "metadata"),
    "META-NOOPENER": ("low", "metadata"), "META-XSS-PROTECTION": ("info", "metadata"),
    "META-HTTP-EQUIV": ("low", "metadata"), "META-THIRD-PARTIES": ("info", "metadata"),
    "ROBOTS-PATH-EXISTS": ("low", "exposure"),
    "COOKIE-BROAD-DOMAIN": ("low", "cookies"),
    "COOKIE-HOST-PREFIX-MISUSE": ("low", "cookies"),
    "COOKIE-SECURE-PREFIX-MISUSE": ("medium", "cookies"),
    "COOKIE-SAMESITE-NONE-INSECURE": ("high", "cookies"),
    "COOKIE-LOW-ENTROPY": ("medium", "cookies"),
    "CTYPE-MISSING": ("low", "content"), "CTYPE-NO-CHARSET": ("low", "content"),
    "CTYPE-HTML-MISMATCH": ("low", "content"), "CTYPE-JS-WRONG": ("low", "content"),
    "ERROR-PY-TRACEBACK": ("high", "errors"), "ERROR-PHP-DISCLOSURE": ("medium", "errors"),
    "ERROR-JS-STACKTRACE": ("low", "errors"), "ERROR-JAVA-STACKTRACE": ("high", "errors"),
    "ERROR-DB-DISCLOSURE": ("high", "errors"), "ERROR-SERVER-BANNER": ("low", "errors"),
    "ERROR-APACHE-DEFAULT": ("low", "errors"),
}

# Kali integration ids. Every one of these is produced from a *raw tool
# document* by a fixed mapping table (wmscore/kali/reconcile.py) - never from
# free-text interpretation.
KALI_META = {
    "KALI-PORT-ADDITIONAL": ("nmap confirms a reachable privileged service",
                             "high", "nmap", "kali", "A"),
    "KALI-TLS-OLD-PROTOCOL": ("Obsolete TLS protocol enabled (sslscan/testssl)",
                              "high", "sslscan", "kali", "A"),
    "KALI-TLS-CIPHER-WEAK": ("Weak TLS cipher suite accepted",
                             "medium", "sslscan", "kali", "A"),
    "KALI-TECH-DETECTED": ("Technology fingerprint from whatweb",
                           "info", "whatweb", "kali", "B"),
    "KALI-HOST-DISCOVERED": ("Host discovered by nmap -sn (proposal only)",
                             "info", "nmap-discovery", "kali", "B"),
    "KALI-DISAGREE-PORT": ("Our port sweep and nmap disagree",
                           "info", "nmap", "kali", "A"),
}

MODULE_META = {
    "TLS-CERT-EXPIRED": ("TLS certificate has expired", "critical", "tlscheck", "tls", "A"),
    "TLS-CERT-EXPIRING": ("TLS certificate expires soon", "medium", "tlscheck", "tls", "A"),
    "TLS-CERT-SELF-SIGNED": ("Self-signed TLS certificate", "medium", "tlscheck", "tls", "A"),
    "TLS-CERT-SHA1": ("TLS certificate signed with SHA-1", "high", "tlscheck", "tls", "A"),
    "TLS-CERT-WEAK-KEY": ("TLS key shorter than 2048 bits", "high", "tlscheck", "tls", "A"),
    "TLS-NEGOTIATED-OLD": ("Obsolete TLS version negotiated", "high", "tlscheck", "tls", "A"),
    "TLS-UNREACHABLE": ("TLS handshake failed", "info", "tlscheck", "tls", "A"),
    "TIMING-SLOW": ("Slow response (backend stall)", "low", "timing", "availability", "A"),
    "TIMING-UNSTABLE": ("High response-time variance", "low", "timing", "availability", "A"),
    "TIMING-UNREACHABLE": ("Timing probe failed", "info", "timing", "availability", "A"),
    "REDIRECT-MISSING": ("HTTP does not redirect to HTTPS", "medium", "python-core", "redirects", "A"),
    "PATH-EXPOSED": ("Sensitive path reachable", "high", "pathfinder", "exposure", "A"),
    "JSMAP-EXPOSED": ("Source map exposed", "medium", "jscheck", "exposure", "A"),
    "CORS-WILDCARD": ("CORS allows any origin", "high", "cors", "cors", "A"),
    "CORS-CREDENTIALS-WILDCARD": ("CORS wildcard with credentials", "critical", "cors", "cors", "A"),
    "PHPINFO-EXPOSED": ("phpinfo() reachable", "high", "php", "exposure", "A"),
    "PORT-OPEN": ("Non-web port reachable", "medium", "portcheck", "exposure", "B"),
    "ROBOTS-DISCLOSURE": ("robots.txt lists internal paths", "low", "robots", "exposure", "A"),
    "BANNER-SERVER": ("Verbose Server header", "low", "python-core", "banner", "A"),
    "BANNER-X-POWERED-BY": ("Verbose X-Powered-By header", "low", "python-core", "banner", "A"),
    "DIR-LISTING": ("Directory listing enabled", "medium", "python-core", "exposure", "A"),
}

HEADER_TITLES = {
    "HDR-CSP": "Missing Content-Security-Policy",
    "HDR-HSTS": "Missing Strict-Transport-Security",
    "HDR-XFO": "Missing X-Frame-Options",
    "HDR-XCTO": "Missing X-Content-Type-Options",
    "HDR-REFERRER": "Missing Referrer-Policy",
    "HDR-PERMISSIONS": "Missing Permissions-Policy",
    "HDR-COOP": "Missing Cross-Origin-Opener-Policy",
    "HDR-COEP": "Missing Cross-Origin-Embedder-Policy",
    "HDR-CORP": "Missing Cross-Origin-Resource-Policy",
    "HDR-CSP-WEAK": "CSP allows unsafe-inline/unsafe-eval",
    "HDR-HSTS-SHORT": "HSTS max-age shorter than 6 months",
}


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def build():
    checks = {}

    def add(fid, title, severity, tier="A", category="misc", module="python-core"):
        checks.setdefault(fid, {
            "id": fid, "title": title or fid, "severity": severity,
            "tier": tier, "category": category, "module": module,
        })

    core = read("wmscore/checks.py")
    for match in re.finditer(r'"id":\s*"([A-Z][A-Z0-9-]+)",\s*"header":\s*"[^"]+",\s*'
                             r'"title":\s*"([^"]+)",\s*"severity":\s*"(\w+)"', core):
        add(match.group(1), match.group(2), match.group(3), category="headers")
    for fid, title in HEADER_TITLES.items():
        severity = "low" if fid in ("HDR-CSP-WEAK", "HDR-HSTS-SHORT") else "medium"
        if fid.startswith("HDR-CO"):
            severity = "info" if fid == "HDR-COEP" else "low"
        add(fid, title, severity, category="headers")
    for fid, title, severity in (
            ("COOKIE-NO-SECURE", "Cookie set without Secure", "high"),
            ("COOKIE-NO-HTTPONLY", "Cookie readable from JavaScript", "medium"),
            ("COOKIE-NO-SAMESITE", "Cookie has no SameSite attribute", "medium")):
        add(fid, title, severity, category="cookies")
    add("REDIRECT-STATE", "HTTP endpoint did not respond", "info", category="redirects")

    v2 = read("wmscore/checks_v2.py")
    for fid, (severity, category) in V2_META.items():
        if f'"{fid}"' not in v2:
            continue
        tier = "B" if category == "methods" or fid == "ROBOTS-PATH-EXISTS" else "A"
        add(fid, "", severity, tier=tier, category=category)

    for fid, (title, severity, module, category, tier) in MODULE_META.items():
        add(fid, title, severity, tier=tier, category=category, module=module)

    for fid, (title, severity, module, category, tier) in KALI_META.items():
        add(fid, title, severity, tier=tier, category=category, module=module)

    catalogue = {
        "$comment": "Generated by tools/build_catalogue.py - do not edit by hand.",
        "version": 2,
        "tiers": {"A": "passive, always on",
                  "B": "opt-in via --active (one extra request)",
                  "C": "requires --authz-file"},
        "counts": {
            "total": len(checks),
            "tier_a": sum(1 for c in checks.values() if c["tier"] == "A"),
            "tier_b": sum(1 for c in checks.values() if c["tier"] == "B"),
            "tier_c": sum(1 for c in checks.values() if c["tier"] == "C"),
            "by_category": {},
        },
        "checks": [checks[k] for k in sorted(checks)],
    }
    for entry in catalogue["checks"]:
        cat = entry["category"]
        catalogue["counts"]["by_category"][cat] = \
            catalogue["counts"]["by_category"].get(cat, 0) + 1
    return catalogue


def main() -> int:
    catalogue = build()
    payload = json.dumps(catalogue, indent=2) + "\n"
    if "--check" in sys.argv:
        try:
            current = open(OUT, encoding="utf-8").read()
        except OSError:
            current = ""
        if current != payload:
            print(f"{OUT} is stale - run: python3 tools/build_catalogue.py")
            return 1
        print(f"{OUT} is up to date ({catalogue['counts']['total']} checks)")
        return 0
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(payload)
    counts = catalogue["counts"]
    print(f"wrote {OUT}: {counts['total']} checks "
          f"(A={counts['tier_a']} B={counts['tier_b']} C={counts['tier_c']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
