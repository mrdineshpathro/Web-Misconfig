"""Confidence scoring and environment fingerprinting (v2 features 3 & 7).

Why this exists
---------------
A configuration scanner that cannot say *how sure it is* forces the operator to
re-verify everything by hand. v2 assigns one of three levels to every finding:

  certain    the response proves the condition directly, and a second
             implementation or a second request agrees (or it is trivially
             provable, e.g. a 200 with a phpinfo table).
  firm       the response proves it, but one class of doubt remains: a CDN/WAF
             may have injected headers, or only one probe was taken.
  tentative  the observation is indirect: soft-404 ambiguity, timing-based
             findings, or a single sample with high variance.

The rules below are deliberately conservative: when in doubt, downgrade.
"""

import hashlib
import re
from typing import Dict, List, Optional

from .findings import CONFIDENCE_ORDER, Finding

# --------------------------------------------------------------------------
# Finding classes whose evidence is inherently indirect.
# --------------------------------------------------------------------------
INHERENTLY_TENTATIVE = ("TIMING-UNSTABLE", "TIMING-SLOW", "TMING", "SOFT404")

# Which checks are *directly* provable from the response itself. Everything
# else (inference, heuristics, header absence that could be injected by an
# edge) starts at "firm" and needs corroboration to become "certain".
# Directly provable = the bytes in front of you contain the proof.
DIRECT_PREFIXES = (
    "COOKIE-",        # Set-Cookie is literally in the response
    "BANNER-",        # header text is in the response
    "META-SRI",       # the <script> tag is in the body
    "META-NOOPENER",  # the <a> tag is in the body
    "META-MIXED-CONTENT",
    "META-THIRD-PARTIES",
    "CTYPE-",         # Content-Type header is in the response
    "ERROR-",         # the stack trace is in the body
    "PHPINFO-",
    "DIR-LISTING",
    "REDIRECT-DOWNGRADE",
    "REDIRECT-LOOP",
    "METHOD-TRACE-ENABLED",
)
# These are absence claims: the header is missing *here*, but a CDN, reverse
# proxy or WAF could be responsible. Without an edge fingerprint we cannot
# prove the origin is at fault, so they cap at "firm".
HEDGED_PREFIXES = ("HDR-", "CSP-", "CACHE-", "SEC-", "PERM-", "REF-")
QUIET_HEADERS = ("hdr-hsts", "hdr-hsts-short")     # often injected by an edge


# --------------------------------------------------------------------------
# Edge / WAF fingerprinting (feature 7) - header and cookie based only.
# --------------------------------------------------------------------------
EDGE_SIGNATURES = [
    ("cloudflare", [("server", r"cloudflare"), ("cf-ray", r"."), ("cf-cache-status", r".")]),
    ("akamai", [("server", r"akamaighost|akamai"), ("x-akamai-transformed", r".")]),
    ("fastly", [("x-served-by", r"cache-"), ("x-fastly-request-id", r"."),
                ("via", r"varnish")]),
    ("cloudfront", [("x-amz-cf-id", r"."), ("via", r"cloudfront"), ("x-cache", r"cloudfront")]),
    ("imperva/incapsula", [("x-iinfo", r"."), ("server", r"incapsula")]),
    ("sucuri", [("x-sucuri-id", r"."), ("server", r"sucuri")]),
    ("awselb", [("server", r"awselb"), ("x-amzn-requestid", r".")]),
    ("azure-frontdoor", [("x-azure-ref", r"."), ("server", r"azure")]),
    ("nginx", [("server", r"nginx")]),
    ("apache", [("server", r"apache")]),
    ("caddy", [("server", r"caddy")]),
    ("iis", [("server", r"microsoft-iis")]),
    ("gunicorn", [("server", r"gunicorn")]),
    ("envoy/istio", [("server", r"envoy"), ("x-envoy-upstream-service-time", r".")]),
    ("varnish", [("x-varnish", r"."), ("via", r"varnish")]),
    ("traefik", [("server", r"traefik")]),
]


def fingerprint(headers: Dict[str, str]) -> Dict[str, object]:
    """Identify the edge/proxy/server stack from response headers."""
    lowered = {k.lower(): str(v) for k, v in (headers or {}).items()}
    detected = []
    for name, rules in EDGE_SIGNATURES:
        for header, pattern in rules:
            value = lowered.get(header, "")
            if value and re.search(pattern, value, re.I):
                detected.append(name)
                break
    # A CDN/WAF is what makes header findings uncertain.
    proxy_like = {"cloudflare", "akamai", "fastly", "cloudfront", "imperva/incapsula",
                  "sucuri", "awselb", "azure-frontdoor", "varnish", "envoy/istio", "traefik"}
    return {
        "detected": sorted(detected),
        "behind_proxy": bool(proxy_like & set(detected)),
        "server": lowered.get("server", ""),
    }


def response_fingerprint(status: int, headers: Dict[str, str], body: bytes) -> str:
    """Stable hash of a normalised response (feature 12 groundwork).

    Volatile values (dates, request ids, nonces, ETags) are stripped so the same
    page on two days hashes identically.
    """
    volatile = re.compile(
        r"(date|set-cookie|etag|x-request-id|x-amz-cf-id|cf-ray|age|expires|"
        r"last-modified|x-runtime|content-length|report-to|nel)$", re.I)
    parts = [f"{status}"]
    for key in sorted(headers or {}):
        if volatile.search(key):
            continue
        parts.append(f"{key.lower()}:{headers[key]}")
    digest = hashlib.sha256("\n".join(parts).encode("utf-8", "replace"))
    # Body contributes only its length bucket: page chrome changes constantly.
    if body:
        digest.update(b"|bodylen:" + str(len(body) // 64).encode())
    return digest.hexdigest()[:32]


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------
def assign(findings: List[Finding], edge: Optional[Dict[str, object]] = None,
           corroborated: Optional[List[str]] = None) -> List[Finding]:
    """Set confidence/hint on every finding according to the documented rules."""
    edge = edge or {}
    behind_proxy = bool(edge.get("behind_proxy"))
    detected = edge.get("detected") or []
    corroborated = set(corroborated or [])

    for f in findings:
        explicit = f.confidence if f.confidence in CONFIDENCE_ORDER else ""
        if f.id.startswith(INHERENTLY_TENTATIVE):
            f.confidence = "tentative"
            f.hint = f.hint or "timing/behaviour based - re-run to confirm"
            continue

        header_family = f.id.lower().startswith(("hdr-", "csp-", "cache-", "sec-"))
        if behind_proxy and header_family:
            f.confidence = "tentative"
            f.hint = (f"header findings are unreliable behind {'/'.join(detected[:2])}: "
                      "the edge may add or strip headers - verify against the origin")
            continue

        if "[confirmed by" in f.evidence:
            f.confidence = "certain"
            f.hint = "two independent modules agree"
            continue

        if f.module == "kali":
            # a Kali finding is already second-engine evidence: never overwrite
            # its hint with the generic "absence observed once" boilerplate
            f.hint = f.hint or "reported by a Kali tool from the raw document"
            continue

        if f.id.startswith(DIRECT_PREFIXES):
            f.confidence = "certain"
            f.hint = f.hint or "the proof is in the response bytes captured here"
            continue

        if explicit in ("firm", "tentative"):
            f.confidence = explicit
            f.hint = f.hint or "single observation - re-run or corroborate to upgrade"
            continue

        f.confidence = "firm"
        f.hint = f.hint or ("absence observed once; a proxy/CDN could own this header - "
                            "corroborate to upgrade to certain")


def upgrade_from_corroboration(findings: List[Finding], module_names: List[str]) -> None:
    """Upgrade confidence when several modules agree on the same check.

    Called after de-duplication: if two *different* modules produced evidence
    for the same (id, url), the merged finding already says
    "[confirmed by X]" - that is our corroboration signal.
    """
    for f in findings:
        if "[confirmed by" in f.evidence:
            f.confidence = "certain"
            f.hint = "two independent modules agree"


# --------------------------------------------------------------------------
# Corroboration degree (feature: how much of this report was cross-checked?)
# --------------------------------------------------------------------------
CORROBORATION_LEVELS = ("none", "partial", "strong")


def corroboration_degree(findings: List[Finding], kali_active: bool = False) -> str:
    """How much of the report was independently confirmed by a second engine.

    ``none``    - nothing was cross-checked (the honest default)
    ``partial`` - some findings were corroborated
    ``strong``  - the majority of findings carry second-engine evidence
    """
    if not findings:
        return "none"
    corroborated = [f for f in findings if "[confirmed by" in f.evidence]
    if not corroborated:
        # a Kali tool did run and produced findings, so the report is not a
        # single-engine view even if nothing was upgraded
        return "partial" if kali_active else "none"
    return "strong" if len(corroborated) * 2 >= len(findings) else "partial"


DISCLOSURE_TEXT = {
    "none": ("Single-engine scan: every finding comes from this tool's own "
             "requests. Run with --kali to corroborate findings with Kali's "
             "read-only tools (nmap, sslscan, openssl)."),
    "partial": ("Partially cross-checked: some findings were independently "
                "confirmed by a second engine (see the evidence text for "
                "'confirmed by <tool>')."),
    "strong": ("Strongly corroborated: the majority of findings were "
               "independently confirmed by a second engine."),
}


def disclosure(degree: str) -> str:
    return DISCLOSURE_TEXT.get(degree, DISCLOSURE_TEXT["none"])
