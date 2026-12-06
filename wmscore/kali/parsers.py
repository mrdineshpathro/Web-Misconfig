"""Parsers: tool documents -> plain dicts.

Rules every parser here follows:

* **Never raise.** A truncated, hostile or version-drifted document returns an
  empty result with an ``error`` note; the scan continues.
* **Never invent.** A parser reports what the document says. Verdicts are made
  in ``reconcile.py`` from a fixed mapping table.
* **No network, no clock, no randomness.** Parsers are pure functions of their
  input string, so they can be tested from committed fixtures.
"""

import json
import re
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional


# ---------------------------------------------------------------------------
# nmap -oX
# ---------------------------------------------------------------------------
def nmap_xml(text: str) -> dict:
    """Parse ``nmap -oX -`` into hosts/ports/services.

    Also understands ``nmap -sn`` output (hosts with no ports).
    """
    result = {"hosts": [], "error": ""}
    if not text or "<nmaprun" not in text:
        result["error"] = "not an nmap XML document"
        return result
    try:
        root = ET.fromstring(text.strip())
    except ET.ParseError as exc:
        result["error"] = f"malformed nmap XML: {exc}"
        return result

    result["scanner"] = root.get("scanner", "")
    result["version"] = root.get("version", "")
    result["args"] = root.get("args", "")
    result["started"] = root.get("startstr", "")

    for host in root.findall("host"):
        state = host.find("status")
        if state is not None and state.get("state") not in (None, "up"):
            continue
        entry = {"addresses": [], "hostnames": [], "ports": []}
        for addr in host.findall("address"):
            entry["addresses"].append({"addr": addr.get("addr"),
                                       "type": addr.get("addrtype")})
        for name in host.findall("hostnames/hostname"):
            entry["hostnames"].append(name.get("name"))
        for port in host.findall("ports/port"):
            state_el = port.find("state")
            service = port.find("service")
            entry["ports"].append({
                "port": int(port.get("portid", "0") or 0),
                "protocol": port.get("protocol", "tcp"),
                "state": (state_el.get("state") if state_el is not None else "unknown"),
                "reason": (state_el.get("reason") if state_el is not None else ""),
                "service": (service.get("name") if service is not None else ""),
                "product": (service.get("product") if service is not None else ""),
                "version": (service.get("version") if service is not None else ""),
                "extrainfo": (service.get("extrainfo") if service is not None else ""),
                "tunnel": (service.get("tunnel") if service is not None else ""),
            })
        # script output is kept verbatim: it is evidence, not a verdict
        scripts = []
        for script in host.findall("hostscript/script"):
            scripts.append({"id": script.get("id", ""),
                            "output": (script.get("output") or "")[:2000]})
        for port in host.findall("ports/port"):
            for script in port.findall("script"):
                scripts.append({"id": script.get("id", ""),
                                "port": port.get("portid"),
                                "output": (script.get("output") or "")[:2000]})
        if scripts:
            entry["scripts"] = scripts
        result["hosts"].append(entry)
    return result


# ---------------------------------------------------------------------------
# sslscan --xml
# ---------------------------------------------------------------------------
WEAK_PROTOCOLS = ("ssl", "tlsv1.0", "tlsv1.1")
WEAK_CIPHERS = re.compile(r"(RC4|3DES|DES|NULL|EXPORT|MD5|anon|ADH|AECDH)", re.I)


def sslscan_xml(text: str) -> dict:
    result = {"hosts": [], "error": ""}
    if not text or "<document" not in text.lower():
        result["error"] = "not an sslscan XML document"
        return result
    try:
        root = ET.fromstring(text.strip())
    except ET.ParseError as exc:
        result["error"] = f"malformed sslscan XML: {exc}"
        return result

    for host in root.iter("ssltest"):
        entry = {
            "host": host.get("host", ""),
            "port": host.get("port", ""),
            "protocols": [],
            "ciphers": [],
            "certificates": [],
            "renegotiation": (host.get("renegotiation") or ""),
            "compression": (host.get("compression") or ""),
            "heartbleed": (host.get("heartbleed") or ""),
        }
        for proto in host.iter("protocol"):
            entry["protocols"].append({
                "type": proto.get("type", ""),        # "ssl" | "tls"
                "version": proto.get("version", ""),  # "1.0", "1.2", "1.3"
                "enabled": (proto.get("enabled") or "").lower() == "1",
            })
        for cipher in host.iter("cipher"):
            entry["ciphers"].append({
                "status": (cipher.get("status") or "").lower(),
                "sslversion": cipher.get("sslversion", ""),
                "bits": cipher.get("bits", ""),
                "cipher": cipher.get("cipher", ""),
                "strength": (cipher.get("strength") or ""),
            })
        for cert in host.iter("certificate"):
            entry["certificates"].append({
                "type": cert.get("type", ""),
                "subject": (cert.findtext("subject") or "").strip(),
                "issuer": (cert.findtext("issuer") or "").strip(),
                "not_valid_before": (cert.findtext("not-valid-before") or "").strip(),
                "not_valid_after": (cert.findtext("not-valid-after") or "").strip(),
                "signature_algorithm": (cert.findtext("signature-algorithm") or "").strip(),
                "key_strength": (cert.findtext("key-strength") or "").strip(),
                "self_signed": (cert.findtext("self-signed") or "").strip(),
                "expired": (cert.findtext("expired") or "").strip(),
            })
        result["hosts"].append(entry)
    if not result["hosts"]:
        result["error"] = "no <ssltest> element found"
    return result


def weak_protocols(doc: dict) -> List[str]:
    """Enabled protocols older than TLS 1.2 (the fixed mapping table)."""
    out = []
    for host in doc.get("hosts", []):
        for proto in host.get("protocols", []):
            if not proto.get("enabled"):
                continue
            version = proto.get("version", "")
            if proto.get("type") == "ssl" or version in ("1.0", "1.1"):
                label = f"{proto.get('type', 'tls').upper()}v{version}"
                if label not in out:
                    out.append(label)
    return out


def weak_ciphers(doc: dict, limit: int = 8) -> List[str]:
    out = []
    for host in doc.get("hosts", []):
        for cipher in host.get("ciphers", []):
            if cipher.get("status") not in ("accepted", ""):
                continue
            name = cipher.get("cipher", "")
            if WEAK_CIPHERS.search(name) and name not in out:
                out.append(name)
            if len(out) >= limit:
                return out
    return out


# ---------------------------------------------------------------------------
# testssl.sh --jsonfile
# ---------------------------------------------------------------------------
def testssl_json(text: str) -> dict:
    result = {"findings": [], "grade": "", "error": ""}
    if not text or not text.strip():
        result["error"] = "empty testssl output"
        return result
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        result["error"] = f"malformed testssl JSON: {exc}"
        return result
    # testssl emits either a list of sections or an object with "scanResult"
    entries = data if isinstance(data, list) else data.get("scanResult") or []
    if isinstance(entries, dict):
        entries = [entries]
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        ident = str(entry.get("id", ""))
        severity = str(entry.get("severity", "")).upper()
        finding = str(entry.get("finding", ""))[:600]
        if not ident:
            continue
        if ident.startswith("overall_grade") or ident == "grade":
            result["grade"] = finding.strip()
        result["findings"].append({"id": ident, "severity": severity,
                                   "finding": finding})
    result["engine"] = (data.get("engine", "") if isinstance(data, dict) else "")
    result["version"] = (data.get("version", "") if isinstance(data, dict) else "")
    return result


def testssl_problems(doc: dict, min_rank: str = "LOW") -> List[dict]:
    """Severe lines only - testssl is extremely chatty by design."""
    order = ["INFO", "OK", "LOW", "MEDIUM", "HIGH", "CRITICAL", "WARN"]
    floor = order.index(min_rank) if min_rank in order else order.index("LOW")
    out = []
    for entry in doc.get("findings", []):
        rank = entry.get("severity", "")
        if rank in order and order.index(rank) >= floor and rank not in ("OK", "INFO"):
            out.append(entry)
    return out


# ---------------------------------------------------------------------------
# whatweb --log-json (one JSON object per line)
# ---------------------------------------------------------------------------
def whatweb_json(text: str) -> dict:
    result = {"targets": [], "error": ""}
    if not text or not text.strip():
        result["error"] = "empty whatweb output"
        return result
    for line in text.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue                      # log-json may emit a banner line
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        plugins = entry.get("plugins") or {}
        tech = {}
        for name, payload in plugins.items():
            if not isinstance(payload, dict):
                continue
            meta = []
            for key in ("version", "string", "model", "account"):
                if payload.get(key):
                    value = payload[key]
                    meta.append(" ".join(value) if isinstance(value, list) else str(value))
            tech[name] = "; ".join(meta)[:120]
        result["targets"].append({
            "target": entry.get("target", ""),
            "http_status": entry.get("http_status"),
            "plugins": tech,
        })
    if not result["targets"]:
        result["error"] = "no JSON objects in whatweb output"
    return result


# ---------------------------------------------------------------------------
# openssl s_client -brief
# ---------------------------------------------------------------------------
def openssl_txt(text: str) -> dict:
    result = {"protocol": "", "cipher": "", "verify": "", "error": ""}
    if not text:
        result["error"] = "empty openssl output"
        return result
    proto = re.search(r"Protocol version:\s*(\S+)", text)
    if proto:
        result["protocol"] = proto.group(1)
    cipher = re.search(r"Ciphers common between both SSL end points:\s*(\S+)|"
                       r"Ciphersuite:\s*(\S+)", text)
    if cipher:
        result["cipher"] = (cipher.group(1) or cipher.group(2) or "")
    verify = re.search(r"Verification:\s*(\w+)|Verification error: (.+)", text)
    if verify:
        result["verify"] = (verify.group(1) or verify.group(2) or "").strip()
    bits = re.search(r"Server public key is (\d+) bit", text)
    if bits:
        result["key_bits"] = bits.group(1)
    peer = re.search(r"Peer signature type:\s*(\S+)", text)
    if peer:
        result["signature_type"] = peer.group(1)
    expires = re.search(r"notAfter=(.+)", text)
    if expires:
        result["not_after"] = expires.group(1).strip()
    if not (result["protocol"] or result["cipher"] or result["verify"]):
        result["error"] = "unrecognised openssl output"
    return result


def openssl_weak_protocol(doc: dict) -> Optional[str]:
    """Return 'TLSv1'/'TLSv1.1'/'SSLv3' when openssl negotiated something old."""
    proto = (doc.get("protocol") or "").lower()
    for weak in ("sslv3", "tlsv1.0", "tlsv1"):
        if proto.startswith(weak):
            if weak == "tlsv1" and proto.startswith("tlsv1.") and proto not in (
                    "tlsv1.0", "tlsv1"):
                return None          # TLSv1.2/1.3 is fine
            return doc.get("protocol")
    return None


PARSERS = {
    "nmap_xml": nmap_xml,
    "sslscan_xml": sslscan_xml,
    "testssl_json": testssl_json,
    "whatweb_json": whatweb_json,
    "openssl_txt": openssl_txt,
}


def parse(parser_name: str, text: str) -> dict:
    """Dispatch by name; an unknown parser is an error, never an exception."""
    parser = PARSERS.get(parser_name)
    if parser is None:
        return {"error": f"unknown parser {parser_name!r}"}
    try:
        return parser(text)
    except Exception as exc:  # noqa: BLE001 - a parser must never kill a scan
        return {"error": f"{parser_name}: {type(exc).__name__}: {exc}"}
