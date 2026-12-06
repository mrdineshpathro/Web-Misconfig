"""Suppression rules (v2 features 6 & 8).

A suppression is an *explicit, expiring, justified* decision to hide a finding.
Anything less is how audit tools lie to their users, so this module enforces:

  * every rule needs an id glob, a reason and an expiry date;
  * expired rules stop matching automatically (and are reported as warnings);
  * suppressed findings are *not* deleted - they travel in the report with
    ``suppressed: true`` so a reviewer can always see what was hidden.

File format (``.wms-suppress.yml`` by default, JSON also accepted):

    version: 1
    rules:
      - id: HDR-PERMISSIONS          # exact id or glob, e.g. "HDR-*"
        url: "https://legacy.example.com/*"   # optional glob
        reason: "Marketing microsite, no owner, accepted risk"
        ticket: "SEC-4412"
        expires: 2026-06-01          # required; YYYY-MM-DD
        added_by: mrdineshpathro

Only a small YAML subset is parsed (no dependency on PyYAML): a top-level
``version`` and a ``rules`` list of flat ``key: value`` mappings. Nested YAML is
rejected with a clear error instead of being silently misread.
"""

import datetime
import fnmatch
import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .findings import Finding

DEFAULT_PATH = ".wms-suppress.yml"


class SuppressionError(ValueError):
    """Raised for a malformed suppression file."""


@dataclass
class Rule:
    id: str = "*"
    url: str = "*"
    reason: str = ""
    ticket: str = ""
    expires: Optional[datetime.date] = None
    added_by: str = ""

    @property
    def is_expired(self) -> bool:
        return self.expires is not None and self.expires < datetime.date.today()

    def matches(self, finding: Finding) -> bool:
        return (fnmatch.fnmatch(finding.id, self.id)
                and fnmatch.fnmatch(finding.url, self.url))


@dataclass
class SuppressionSet:
    rules: List[Rule] = field(default_factory=list)
    source: str = ""
    warnings: List[str] = field(default_factory=list)
    version: int = 1

    def summary(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "rules": len(self.rules),
            "active": len([r for r in self.rules if not r.is_expired]),
            "expired": len([r for r in self.rules if r.is_expired]),
            "warnings": self.warnings,
        }


def _parse_scalar(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _strip_comment(line: str) -> str:
    """Drop a trailing comment while respecting quoted values."""
    out, quote = [], None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def _parse_yaml_subset(content: str) -> Dict[str, object]:
    """Parse the tiny YAML subset documented above."""
    data: Dict[str, object] = {"rules": []}
    current: Optional[Dict[str, str]] = None
    in_rules = False
    for lineno, raw in enumerate(content.splitlines(), 1):
        line = _strip_comment(raw)
        if not line.strip():
            continue
        stripped = line.strip()
        if stripped.startswith("version:"):
            data["version"] = _parse_scalar(stripped.split(":", 1)[1])
            continue
        if stripped in ("rules: []", "rules:[]"):   # explicit empty list
            in_rules = True
            continue
        if stripped == "rules:":
            in_rules = True
            continue
        if not in_rules:
            raise SuppressionError(f"line {lineno}: unexpected content outside 'rules:' - {stripped}")
        if stripped.startswith("- ") or stripped == "-":
            if current:
                data["rules"].append(current)
            current = {}
            stripped = stripped[2:].strip() if stripped.startswith("- ") else ""
            if not stripped:
                continue
        if ":" not in stripped:
            raise SuppressionError(f"line {lineno}: expected 'key: value', got {stripped!r}")
        if current is None:
            raise SuppressionError(f"line {lineno}: rule entry must start with '- '")
        key, value = stripped.split(":", 1)
        current[key.strip()] = _parse_scalar(value)
    if current:
        data["rules"].append(current)
    return data


def _parse_date(value: str, rule_id: str) -> datetime.date:
    try:
        return datetime.date.fromisoformat(str(value).strip())
    except ValueError as exc:
        raise SuppressionError(
            f"rule {rule_id!r}: invalid 'expires' {value!r} (use YYYY-MM-DD)") from exc


def load(path: str = DEFAULT_PATH) -> SuppressionSet:
    """Load a suppression file. A missing file is not an error (empty set)."""
    result = SuppressionSet(source=path)
    if not path or not os.path.isfile(path):
        return result
    try:
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
    except OSError as exc:
        result.warnings.append(f"cannot read {path}: {exc}")
        return result

    try:
        if content.lstrip().startswith("{"):
            data = json.loads(content)
        else:
            data = _parse_yaml_subset(content)
    except (json.JSONDecodeError, SuppressionError) as exc:
        result.warnings.append(f"{path}: {exc}")
        return result

    try:
        result.version = int(data.get("version", 1))
    except (TypeError, ValueError):
        result.warnings.append(f"{path}: version must be an integer, ignoring")

    for index, entry in enumerate(data.get("rules") or [], 1):
        if not isinstance(entry, dict):
            result.warnings.append(f"rule #{index} is not a mapping, skipped")
            continue
        rule_id = str(entry.get("id") or "*")
        reason = str(entry.get("reason") or "").strip()
        if not reason:
            result.warnings.append(f"rule {rule_id!r} has no reason - ignored (a suppression needs a justification)")
            continue
        if not entry.get("expires"):
            result.warnings.append(f"rule {rule_id!r} has no expiry - ignored (suppressions must expire)")
            continue
        try:
            rule = Rule(
                id=rule_id,
                url=str(entry.get("url") or "*"),
                reason=reason,
                ticket=str(entry.get("ticket") or ""),
                expires=_parse_date(entry["expires"], rule_id),
                added_by=str(entry.get("added_by") or ""),
            )
        except SuppressionError as exc:
            result.warnings.append(str(exc))
            continue
        if rule.is_expired:
            result.warnings.append(
                f"rule {rule.id!r} expired on {rule.expires} - matching findings are reported again")
        result.rules.append(rule)
    return result


def apply(findings: List[Finding], suppressions: SuppressionSet) -> Tuple[List[Finding], int]:
    """Mark findings that match an active rule. Returns (findings, count)."""
    matched = 0
    for f in findings:
        for rule in suppressions.rules:
            if rule.is_expired or not rule.matches(f):
                continue
            f.suppressed = True
            f.suppression_reason = (
                f"{rule.reason} (ticket {rule.ticket})" if rule.ticket else rule.reason)
            matched += 1
            break
    return findings, matched


def template() -> str:
    """A commented starter file that `wms suppress --init` writes."""
    return """# WebMisconfigurationScanner suppression file (v2)
# Every rule needs: id (glob ok), reason, expires (YYYY-MM-DD). Optional: url, ticket.
# Expired rules stop matching automatically and are listed in the report.
version: 1
rules: []
#  - id: HDR-PERMISSIONS
#    url: "https://legacy.example.com/*"
#    reason: "Marketing microsite owned by another team; risk accepted"
#    ticket: "SEC-4412"
#    expires: 2026-06-01
#    added_by: mrdineshpathro
"""
