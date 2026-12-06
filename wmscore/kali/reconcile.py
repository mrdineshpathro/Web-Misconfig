"""Reconciliation: how a third-party observation becomes a finding.

This is the only module allowed to change a verdict, and it is deliberately
conservative. A Kali tool may:

1. **corroborate** a finding we already made -> confidence becomes ``certain``,
   evidence gains ``[confirmed by <tool>]``;
2. **create** a finding from a *fixed* mapping table (open port, old protocol,
   weak cipher) - never from free-text interpretation;
3. **enrich** the report (technology fingerprint) without a finding;
4. **disagree** -> we do *not* silently prefer our own answer. A
   ``KALI-DISAGREE-*`` info finding records both observations, because a
   scanner that quietly overrules its own evidence cannot be trusted.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from ..findings import Finding

MODULE = "kali"
GENTLE_NOTE = ("Performed with the frozen, gentle profile (-T3/-T2, TCP only, "
               "no NSE vuln/brute scripts) after the scope check.")


@dataclass
class Reconciled:
    findings: List[Finding] = field(default_factory=list)
    corroborated: List[str] = field(default_factory=list)   # "PORT-OPEN confirmed by nmap"
    created: List[str] = field(default_factory=list)
    disagreements: List[dict] = field(default_factory=list)
    tech: Dict[str, str] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "corroborated": list(self.corroborated),
            "created": list(self.created),
            "disagreements": list(self.disagreements),
            "tech": dict(self.tech),
            "notes": list(self.notes),
        }


def _finding(fid: str, title: str, severity: str, url: str, evidence: str,
             remediation: str, confidence: str = "firm", category: str = "kali",
             cwe: str = "", cvss: Optional[float] = None,
             reference: str = "", tier: str = "A") -> Finding:
    return Finding(
        id=fid, title=title, severity=severity, category=category, url=url,
        evidence=evidence, remediation=remediation, reference=reference,
        module=MODULE, cwe=cwe, cvss=cvss, confidence=confidence, tier=tier,
    )


# ---------------------------------------------------------------------------
# nmap
# ---------------------------------------------------------------------------
PORT_LABELS = {
    21: ("FTP", "medium"), 22: ("SSH", "info"), 23: ("Telnet", "high"),
    25: ("SMTP", "low"), 445: ("SMB", "high"), 1433: ("MSSQL", "high"),
    2375: ("Docker API", "critical"), 3306: ("MySQL", "high"),
    3389: ("RDP", "medium"), 5432: ("PostgreSQL", "high"),
    5900: ("VNC", "high"), 6379: ("Redis", "critical"),
    9200: ("Elasticsearch", "critical"), 11211: ("Memcached", "high"),
    27017: ("MongoDB", "critical"),
}


def reconcile_nmap(doc: dict, target, findings: List[Finding],
                   portcheck_ports: Sequence[int] = ()) -> Reconciled:
    """Merge nmap's port/service view with our own findings."""
    out = Reconciled()
    hosts = doc.get("hosts") or []
    if not hosts:
        out.notes.append("nmap returned no reachable host")
        return out

    for host in hosts:
        open_ports = [p for p in host.get("ports", []) if p.get("state") == "open"]
        discovered = sorted({int(p["port"]) for p in open_ports})

        # 1. our C portcheck said X, nmap says Y ------------- disagreements
        ours = set(int(p) for p in portcheck_ports)
        theirs = set(discovered)
        if ours:
            only_theirs = sorted(theirs - ours)
            only_ours = sorted(ours - theirs)
            if only_theirs:
                out.disagreements.append({
                    "topic": "ports",
                    "ours": sorted(ours), "nmap": sorted(theirs),
                    "detail": f"nmap found ports our sweep did not: {only_theirs}",
                })
            if only_ours:
                out.disagreements.append({
                    "topic": "ports",
                    "ours": sorted(ours), "nmap": sorted(theirs),
                    "detail": (f"our sweep reported ports nmap did not confirm: "
                               f"{only_ours} (firewall/TCP-filtering is the usual "
                               f"cause)"),
                })

        for port in open_ports:
            number = int(port["port"])
            service = port.get("service") or ""
            product = " ".join(x for x in (port.get("product"), port.get("version"),
                                           port.get("extrainfo")) if x).strip()
            label, severity = PORT_LABELS.get(number, (service.upper() or "service", "info"))
            evidence = (f"nmap: {number}/{port.get('protocol', 'tcp')} open "
                        f"({service}{' / ' + product if product else ''}) "
                        f"state-reason={port.get('reason') or 'n/a'}")

            # 2. corroborate an existing PORT-OPEN/BANNER finding -----------
            existing = _find_for_port(findings, number)
            if existing is not None:
                _corroborate(existing, "nmap", evidence)
                out.corroborated.append(f"{existing.id} confirmed by nmap")
                continue

            # 3. create only from the fixed table --------------------------
            if number in PORT_LABELS and severity in ("critical", "high", "medium"):
                finding = _finding(
                    "KALI-PORT-ADDITIONAL",
                    f"nmap confirms reachable {label} on port {number}", severity,
                    target.root_url, evidence,
                    f"Restrict port {number} to the networks that need it "
                    f"(firewall/security group) and require authentication.",
                    confidence="certain", category="exposure",
                    cwe="CWE-1327", cvss={"critical": 9.1, "high": 7.5,
                                         "medium": 5.3}[severity],
                    reference="https://www.tenable.com/blog/cyber-hygiene-exposed-services",
                )
                out.findings.append(finding)
                out.created.append(finding.id)

        # service banners worth surfacing as evidence on the primary finding.
        # Only corroborate when the product actually matches the banner we
        # reported: an Apache banner must not be "confirmed" by an SSH probe.
        for port in open_ports:
            product = " ".join(x for x in (port.get("product"), port.get("version")) if x)
            if not product:
                continue
            banner = _find_matching_banner(findings, product)
            if banner is not None:
                _corroborate(banner, "nmap",
                             f"nmap version probe: port {port['port']} -> {product}")

    return out


def _find_for_port(findings: List[Finding], number: int) -> Optional[Finding]:
    for f in findings:
        if f.id.startswith("PORT") and re.search(rf"\b{number}\b", f.evidence):
            return f
        if f.id == "PORT-OPEN" and re.search(rf"\b{number}\b", f.evidence):
            return f
    return None


def _find_matching_banner(findings: List[Finding],
                          product: str) -> Optional[Finding]:
    """Return a banner finding that the nmap product string actually confirms."""
    product_key = (product.split()[0] if product.split() else "").lower()
    if not product_key:
        return None
    for f in findings:
        if f.id not in ("BANNER-SERVER", "BANNER-X-POWERED-BY"):
            continue
        if product_key and product_key in f.evidence.lower():
            return f
    return None


def _corroborate(finding: Finding, tool: str, evidence: str) -> None:
    """Attach second-engine evidence and promote confidence to certain."""
    if "[confirmed by" not in finding.evidence:
        finding.evidence = f"{finding.evidence} [confirmed by {tool}: {evidence}]".strip()
    finding.confidence = "certain"
    finding.hint = f"independently confirmed by {tool}"


# ---------------------------------------------------------------------------
# TLS (sslscan / testssl / openssl waterfall)
# ---------------------------------------------------------------------------
def reconcile_tls(engine: str, doc: Dict[str, dict], target,
                  findings: List[Finding]) -> Reconciled:
    """Corroborate TLS findings from whichever engine answered."""
    out = Reconciled()
    sslscan_doc = doc.get("sslscan") or {}
    testssl_doc = doc.get("testssl.sh") or {}
    openssl_doc = doc.get("openssl") or {}

    weak_protocols: List[str] = []
    weak_ciphers: List[str] = []
    if sslscan_doc and not sslscan_doc.get("error"):
        from .parsers import weak_ciphers as sc_weak, weak_protocols as sc_protos
        weak_protocols = sc_protos(sslscan_doc)
        weak_ciphers = sc_weak(sslscan_doc)
    if openssl_doc and not openssl_doc.get("error"):
        from .parsers import openssl_weak_protocol
        proto = openssl_weak_protocol(openssl_doc)
        if proto and proto not in weak_protocols:
            weak_protocols.append(proto)
    if testssl_doc and not testssl_doc.get("error"):
        from .parsers import testssl_problems
        for problem in testssl_problems(testssl_doc):
            label = problem.get("id", "")
            if "tls1" in label.lower() and problem.get("severity") in ("HIGH", "MEDIUM"):
                text = problem.get("finding", "")
                if text and text not in weak_protocols:
                    weak_protocols.append(text[:80])
        grade = testssl_doc.get("grade")
        if grade:
            out.tech["tls_grade"] = grade
            out.notes.append(f"testssl.sh overall grade: {grade}")

    # 1. corroborate our TLS-NEGOTIATED-OLD if an engine agrees ------------
    old = next((f for f in findings if f.id == "TLS-NEGOTIATED-OLD"), None)
    if old is not None and weak_protocols:
        _corroborate(old, engine, "protocols enabled: " + ", ".join(weak_protocols[:4]))
        out.corroborated.append(f"TLS-NEGOTIATED-OLD confirmed by {engine}")

    # 2. if no engine confirmed it, keep our finding hedged ----------------
    if old is not None and not weak_protocols and engine:
        out.notes.append(
            f"{engine} did not confirm the obsolete protocol that our handshake saw; "
            f"the finding stays 'firm' and is worth a manual re-check")

    # 3. create from the fixed mapping table only --------------------------
    if weak_protocols and old is None:
        finding = _finding(
            "KALI-TLS-OLD-PROTOCOL", "Obsolete TLS protocol enabled", "high",
            target.root_url, f"{engine}: enabled " + ", ".join(weak_protocols[:4]),
            "Disable SSLv3/TLS 1.0/TLS 1.1; allow TLS 1.2+ only "
            "(nginx: ssl_protocols TLSv1.2 TLSv1.3).",
            confidence="certain", category="tls", cwe="CWE-327", cvss=7.4,
            reference="https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html")
        out.findings.append(finding)
        out.created.append(finding.id)

    if weak_ciphers:
        finding = _finding(
            "KALI-TLS-CIPHER-WEAK", "Weak TLS cipher suite accepted", "medium",
            target.root_url, f"{engine}: " + ", ".join(weak_ciphers[:6]),
            "Restrict to AEAD suites (ECDHE + AES-GCM/CHACHA20); remove RC4/3DES/"
            "DES/NULL/EXPORT/MD5 and anonymous suites.",
            confidence="certain", category="tls", cwe="CWE-327", cvss=5.9,
            reference="https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html")
        out.findings.append(finding)
        out.created.append(finding.id)

    # 4. certificate facts are evidence for our own cert findings ----------
    for host in (sslscan_doc.get("hosts") or []):
        for cert in host.get("certificates", []):
            if cert.get("expired", "").lower() in ("true", "yes"):
                expired = next((f for f in findings if f.id == "TLS-CERT-EXPIRED"), None)
                if expired is not None:
                    _corroborate(expired, "sslscan",
                                 f"certificate notAfter={cert.get('not_valid_after')}")
                    out.corroborated.append("TLS-CERT-EXPIRED confirmed by sslscan")
            if cert.get("self_signed", "").lower() in ("true", "yes"):
                selfsigned = next((f for f in findings if f.id == "TLS-CERT-SELF-SIGNED"), None)
                if selfsigned is not None:
                    _corroborate(selfsigned, "sslscan", "certificate is self-signed")
                    out.corroborated.append("TLS-CERT-SELF-SIGNED confirmed by sslscan")
    return out


# ---------------------------------------------------------------------------
# whatweb
# ---------------------------------------------------------------------------
def reconcile_tech(doc: dict, target) -> Reconciled:
    out = Reconciled()
    for entry in doc.get("targets", []):
        for name, meta in (entry.get("plugins") or {}).items():
            out.tech[name] = meta
    if out.tech:
        names = ", ".join(f"{k}{(' ' + v) if v else ''}" for k, v in
                          sorted(out.tech.items())[:8])
        out.findings.append(_finding(
            "KALI-TECH-DETECTED", "Technology fingerprint from whatweb", "info",
            target.root_url, names,
            "Not a vulnerability by itself: keep the stack patched and remove "
            "version banners where you can.",
            confidence="certain", category="fingerprint", cvss=0.0, tier="B"))
        out.created.append("KALI-TECH-DETECTED")
    return out


def reconcile_discovery(doc: dict, cap: int = 32) -> Reconciled:
    """Turn `nmap -sn` hosts into *proposals*, never into scanned targets."""
    out = Reconciled()
    hosts = []
    for host in doc.get("hosts", []):
        addr = next((a["addr"] for a in host.get("addresses", [])
                     if a.get("type") == "ipv4"), None)
        if not addr:
            continue
        names = [n for n in host.get("hostnames", []) if n]
        hosts.append((addr, names))
    if len(hosts) > cap:
        out.notes.append(f"discovery truncated to {cap} hosts (cap); "
                         f"{len(hosts)} were up")
        hosts = hosts[:cap]
    if not hosts:
        out.notes.append("discovery found no additional hosts")
    else:
        out.notes.append(
            "discovered hosts are PROPOSALS: review kali-discovered.txt and "
            "pass it to --targets-file. Nothing was scanned automatically.")
    return out
