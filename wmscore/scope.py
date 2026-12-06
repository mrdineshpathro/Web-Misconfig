"""Hard scope enforcement (v2 feature 36).

This is the module that makes "scan 200 hosts" safe. Every URL the scanner is
about to touch - including URLs discovered in a redirect chain or a sitemap -
is checked against an explicit allow-list. If it is not listed, the request is
refused and the refusal is *reported*, never silently dropped.

Scopes can be built from:
  * the target the user typed (always the narrowest scope),
  * ``--scope`` flags (extra hosts/prefixes),
  * a signed authorization file supplied with ``--authz-file`` (tier-C gates).

An authorization file is plain text so it can be signed and archived:

    # wms-authorization-2026-12.txt
    engagement: ACME-Q1-2026
    authorised_by: Jane Doe <jane@acme.example>
    valid_until: 2026-03-31
    scope:
      - https://www.example.com
      - https://api.example.com/v2/
      - https://*.staging.example.com
"""

import datetime
import fnmatch
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional
from urllib.parse import urlsplit

from .target import Target


class ScopeError(ValueError):
    """Raised when a scope or authorization file is unusable."""


@dataclass
class ScopeDecision:
    allowed: bool
    url: str
    rule: str = ""
    reason: str = ""


@dataclass
class Scope:
    entries: List[str] = field(default_factory=list)   # "scheme://host[:port]/prefix"
    source: str = "target"
    engagement: str = ""
    authorised_by: str = ""
    valid_until: Optional[datetime.date] = None
    refusals: List[dict] = field(default_factory=list)

    # ---------------------------------------------------------------- build
    @classmethod
    def from_target(cls, target: Target, extras: Optional[Iterable[str]] = None) -> "Scope":
        scope = cls(entries=[f"{target.scheme}://{target.netloc}/"], source="target")
        for extra in extras or []:
            scope.add(extra)
        return scope

    def add(self, entry: str) -> None:
        entry = entry.strip()
        if not entry:
            return
        if not re.match(r"^https?://", entry, re.I):
            raise ScopeError(f"scope entry must start with http:// or https:// : {entry!r}")
        if not entry.endswith("/") and "/" not in entry.split("://", 1)[1]:
            entry += "/"
        if entry not in self.entries:
            self.entries.append(entry)

    # ---------------------------------------------------------------- check
    def check(self, url: str) -> ScopeDecision:
        """Is this exact URL inside the authorised scope?"""
        try:
            parts = urlsplit(url)
        except ValueError:
            return ScopeDecision(False, url, reason="unparseable URL")
        if parts.scheme not in ("http", "https"):
            return ScopeDecision(False, url, reason=f"scheme {parts.scheme!r} not allowed")
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"

        for entry in self.entries:
            ep = urlsplit(entry)
            ehost = (ep.hostname or "").lower()
            eport = ep.port or (443 if ep.scheme == "https" else 80)
            if eport != port:
                continue
            if not _host_matches(ehost, host):
                continue
            prefix = ep.path or "/"
            if path == prefix or path.startswith(prefix.rstrip("/") + "/") or prefix == "/":
                return ScopeDecision(True, url, rule=entry)
        return ScopeDecision(False, url,
                             reason="host/port/path not in the authorised scope")

    def require(self, url: str) -> None:
        """Raise ScopeError when a URL leaves the scope."""
        decision = self.check(url)
        if not decision.allowed:
            self.refusals.append({"url": url, "reason": decision.reason})
            raise ScopeError(f"refused out-of-scope request: {url} ({decision.reason})")

    # -------------------------------------------------------------- summary
    def summary(self) -> dict:
        return {
            "entries": list(self.entries),
            "source": self.source,
            "engagement": self.engagement,
            "authorised_by": self.authorised_by,
            "valid_until": self.valid_until.isoformat() if self.valid_until else None,
            "refused_requests": len(self.refusals),
        }


def _host_matches(pattern: str, host: str) -> bool:
    """Exact host, or a ``*.example.com`` wildcard (one or more labels)."""
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]            # ".example.com"
        return host.endswith(suffix) or host == pattern[2:]
    if "*" in pattern:
        return fnmatch.fnmatch(host, pattern)
    return False


# --------------------------------------------------------------------------
# Authorization file
# --------------------------------------------------------------------------
def load_authz(path: str) -> Scope:
    """Parse a signed authorization file into a Scope (tier-C gate)."""
    if not path:
        raise ScopeError("no authorization file supplied")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        raise ScopeError(f"cannot read authorization file {path}: {exc}") from exc

    scope = Scope(source=f"authz:{path}")
    in_scope = False
    for lineno, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        stripped = line.strip()
        if in_scope and stripped.startswith("- "):
            scope.add(stripped[2:].strip())
            continue
        key, _, value = stripped.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "scope":
            in_scope = True
        elif key == "engagement":
            scope.engagement = value
        elif key == "authorised_by":
            scope.authorised_by = value
        elif key == "valid_until":
            try:
                scope.valid_until = datetime.date.fromisoformat(value)
            except ValueError as exc:
                raise ScopeError(f"line {lineno}: valid_until must be YYYY-MM-DD") from exc
        else:
            in_scope = False

    if not scope.entries:
        raise ScopeError(f"{path}: no 'scope:' entries found")
    if not scope.authorised_by:
        raise ScopeError(f"{path}: 'authorised_by' is required - an unsigned scope is not authorization")
    if scope.valid_until and scope.valid_until < datetime.date.today():
        raise ScopeError(f"{path}: authorization expired on {scope.valid_until}")
    return scope


def authz_template() -> str:
    return """# WebMisconfigurationScanner authorization record (tier C)
# Keep this file with the signed engagement paperwork.
engagement: ACME-Q1-2026
authorised_by: Jane Doe <jane@acme.example>
valid_until: 2026-03-31
scope:
  - https://www.example.com
  - https://api.example.com/v2/
"""
