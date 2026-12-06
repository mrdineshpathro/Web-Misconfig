"""Evidence bundles, replay and curl export (v2 features 9, 10, 11).

Every finding can be tied to the exact request/response pair that produced it.
Bundles are written as JSON files (one per finding, plus an index) so they can
be archived, attached to a ticket, or replayed months later.

Bundle layout (``--evidence DIR``)::

    DIR/
      index.json                  # finding id -> file, target, timestamp
      HDR-CSP-<hash>.json         # one bundle per finding
      JSMAP-EXPOSED-<hash>.json

A bundle is deliberately verbose about *what was sent* - an operator has to be
able to prove the tool did nothing else:

    {
      "schema": "wms/evidence/1",
      "finding": {"id": ..., "title": ..., "severity": ...},
      "request": {"method": "GET", "url": "...", "headers": {...}},
      "response": {"status": 200, "headers": {...}, "body_excerpt": "...",
                   "body_sha256": "...", "body_bytes": 1234},
      "tls": {...} , "timing_ms": 12.4,
      "assertion": "response header 'content-security-policy' is absent",
      "replay": "curl -sS -D - -o /dev/null 'https://example.com/'"
    }

``curl --` export (feature 11) turns each bundle into a runnable command, with
the shell-safely-quoted URL and no destructive flags.
"""

import datetime
import hashlib
import json
import os
import re
import shlex
from dataclasses import dataclass
from typing import Dict, List, Optional

from .findings import Finding
from .http_util import Response

SCHEMA = "wms/evidence/1"
BODY_EXCERPT_CHARS = 2000
SENSITIVE_HEADERS = ("set-cookie", "authorization", "cookie", "x-api-key")


# --------------------------------------------------------------------------
# Building a bundle from a live response
# --------------------------------------------------------------------------
def _redact_header(name: str, value: str) -> str:
    """Never archive a credential, but keep the evidence shape."""
    if name.lower() in SENSITIVE_HEADERS and value:
        if name.lower() == "set-cookie":
            # keep the cookie *name* so a finding about flags stays verifiable
            first = value.split(";", 1)[0]
            cookie_name = first.split("=", 1)[0].strip()
            return f"{cookie_name}=<redacted>"
        return "<redacted>"
    return value


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def from_response(finding: Finding, response: Response,
                  assertion: str = "", tls: Optional[dict] = None) -> Dict:
    headers = {k: _redact_header(k, v) for k, v in (response.headers or {}).items()}
    body = response.body or b""
    return {
        "schema": SCHEMA,
        "captured_at": datetime.datetime.now(datetime.timezone.utc)
                       .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "finding": {
            "id": finding.id, "title": finding.title,
            "severity": finding.severity, "confidence": finding.confidence,
            "tier": finding.tier, "module": finding.module, "url": finding.url,
        },
        "request": {
            "method": "GET",
            "url": response.url,
            "headers": {"user-agent": "WebMisconfigScanner (evidence capture)"},
        },
        "response": {
            "status": response.status,
            "reason": response.reason,
            "headers": headers,
            "body_bytes": len(body),
            "body_sha256": _sha256(body) if body else None,
            "body_excerpt": body[:BODY_EXCERPT_CHARS].decode("utf-8", "replace")
            if body else "",
        },
        "tls": tls or {},
        "timing_ms": round(response.elapsed * 1000, 2),
        "assertion": assertion or finding.evidence,
        "replay": curl_command(response.url),
    }


# --------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------
@dataclass
class EvidenceWriter:
    directory: str
    written: int = 0
    errors: List[str] = None
    index: Dict[str, dict] = None

    def __post_init__(self):
        self.errors = [] if self.errors is None else self.errors
        self.index = {} if self.index is None else self.index

    def _safe_name(self, finding: Finding) -> str:
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", f"{finding.id}-{finding.url}").strip("-")
        digest = hashlib.sha256(f"{finding.id}|{finding.url}".encode()).hexdigest()[:8]
        return f"{slug[:80]}-{digest}.json" if slug else f"finding-{digest}.json"

    def add(self, finding: Finding, bundle: Dict) -> Optional[str]:
        if not self.directory:
            return None
        try:
            os.makedirs(self.directory, exist_ok=True)
            name = self._safe_name(finding)
            path = os.path.join(self.directory, name)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(bundle, fh, indent=2, sort_keys=True)
            finding.evidence_id = name
            self.index[name] = {
                "finding_id": finding.id,
                "url": finding.url,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "file": name,
            }
            self.written += 1
            return path
        except OSError as exc:
            self.errors.append(f"cannot write evidence for {finding.id}: {exc}")
            return None

    def close(self, meta: Optional[dict] = None) -> None:
        if not self.directory or not self.index:
            return
        try:
            payload = {
                "schema": SCHEMA,
                "generated_at": datetime.datetime.now(datetime.timezone.utc)
                                .strftime("%Y-%m-%dT%H:%M:%SZ"),
                "meta": meta or {},
                "bundles": self.index,
            }
            with open(os.path.join(self.directory, "index.json"), "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
        except OSError as exc:
            self.errors.append(f"cannot write evidence index: {exc}")


# --------------------------------------------------------------------------
# curl export (feature 11) and replay (feature 10)
# --------------------------------------------------------------------------
def curl_command(url: str, method: str = "GET") -> str:
    """A safe, runnable verification command - read-only by construction."""
    return (f"curl -sS -D - -o /dev/null -X {method} "
            f"-A 'WebMisconfigScanner/1.0 (manual verification)' "
            f"{shlex.quote(url)}")


def export_curl(result: Dict) -> str:
    """Render every finding's verification command as a shell script."""
    lines = [
        "#!/usr/bin/env bash",
        "# Verification commands generated by WebMisconfigurationScanner",
        f"# target: {result.get('target', {}).get('url', '?')}",
        "# Each line re-produces the single request behind one finding.",
        "# Nothing here modifies state - GET only, bodies discarded.",
        "set -u",
        "",
    ]
    for f in result.get("findings") or []:
        if f.get("suppressed"):
            continue
        lines.append(f"# [{f.get('severity')}/{f.get('confidence')}] {f.get('id')} - {f.get('title')}")
        lines.append(curl_command(f.get("url", "")))
        lines.append("")
    return "\n".join(lines)


def load_bundle(path: str) -> Dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"{path}: not a {SCHEMA} bundle")
    return data


# --------------------------------------------------------------------------
# Assertion replay
# --------------------------------------------------------------------------
def replay_assertion(bundle: Dict, response: Response) -> Dict:
    """Re-check a bundle's assertion against a fresh response.

    Returns {"state": "still-failing" | "fixed" | "changed" | "inconclusive"}.
    The checks are intentionally narrow: header presence/absence and status.
    """
    finding = bundle.get("finding") or {}
    original = bundle.get("response") or {}
    fid = str(finding.get("id", ""))
    out = {
        "finding_id": fid,
        "url": (bundle.get("request") or {}).get("url", ""),
        "original_status": original.get("status"),
        "current_status": response.status,
        "error": response.error,
    }
    if not response.ok:
        out["state"] = "inconclusive"
        out["detail"] = f"request failed: {response.error}"
        return out

    header_match = re.match(r"^HDR-([A-Z0-9-]+)$", fid)
    header_map = {
        "CSP": "content-security-policy", "HSTS": "strict-transport-security",
        "XFO": "x-frame-options", "XCTO": "x-content-type-options",
        "REFERRER": "referrer-policy", "PERMISSIONS": "permissions-policy",
    }
    if header_match and header_match.group(1) in header_map:
        header = header_map[header_match.group(1)]
        present = bool(response.header(header))
        out["state"] = "fixed" if present else "still-failing"
        out["detail"] = f"{header}: {'present' if present else 'absent'}"
        return out

    if fid.startswith("PATH-") or fid.startswith("PHPINFO-"):
        exposed = response.status == 200
        out["state"] = "still-failing" if exposed else "fixed"
        out["detail"] = f"HTTP {response.status}"
        return out

    if original.get("status") != response.status:
        out["state"] = "changed"
        out["detail"] = f"status {original.get('status')} -> {response.status}"
        return out

    out["state"] = "inconclusive"
    out["detail"] = "no automatic assertion for this check id - compare the bundle by hand"
    return out
