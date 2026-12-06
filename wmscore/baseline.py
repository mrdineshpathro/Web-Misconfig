"""Baseline comparison (v2 feature 5).

``--baseline previous.json`` turns a full report into a *change* report: only
findings that are new since the baseline are surfaced, everything else is
reported as "known". That is what makes a scanner usable on a schedule - the
nightly run should shout only when something changed.

Design rules:
  * matching is by (id, url) - the same identity de-duplication uses;
  * severity *changes* are reported even when the finding is not new (an
    escalation from medium to critical matters);
  * a missing or unreadable baseline never blocks a scan, it warns.
"""

import json
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .findings import Finding


@dataclass
class Baseline:
    source: str = ""
    key: Tuple[str, str] = ("", "")
    findings: Dict[Tuple[str, str], dict] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.findings)

    def summary(self) -> dict:
        return {
            "source": self.source,
            "known_findings": len(self.findings),
            "warnings": self.warnings,
        }


def load(path: str) -> Baseline:
    base = Baseline(source=path)
    if not path:
        return base
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        base.warnings.append(f"cannot read baseline {path}: {exc}")
        return base

    if isinstance(data, list):          # tolerate a bare findings array
        entries = data
    elif isinstance(data, dict):
        entries = data.get("findings") or []
    else:
        base.warnings.append(f"baseline {path}: unsupported structure")
        return base

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        key = (str(entry.get("id", "")), str(entry.get("url", "")))
        base.findings[key] = entry
    return base


def compare(findings: List[Finding], baseline: Baseline) -> Tuple[List[Finding], dict]:
    """Return (new findings, change summary).

    The returned findings are the same objects with ``new_finding`` set on them
    (via a dynamic attribute that the reporter reads), and the summary carries
    fixed/regressed counts for the report header.
    """
    if not baseline:
        for f in findings:
            f.__dict__["new_finding"] = True
        return findings, {
            "baseline": None, "new": len(findings), "known": 0,
            "fixed": 0, "escalated": 0, "deescalated": 0,
        }

    new_findings: List[Finding] = []

    def _key(finding: Finding):
        fid, _, url = finding.key.partition("::")
        return (fid, url)

    escalated = deescalated = known = 0
    from .findings import SEVERITY_ORDER

    for f in findings:
        previous = baseline.findings.get(_key(f))
        if previous is None:
            f.__dict__["new_finding"] = True
            new_findings.append(f)
            continue
        known += 1
        f.__dict__["new_finding"] = False
        old_sev = str(previous.get("severity", "info")).lower()
        if old_sev in SEVERITY_ORDER and f.severity in SEVERITY_ORDER:
            if SEVERITY_ORDER.index(f.severity) > SEVERITY_ORDER.index(old_sev):
                escalated += 1
                f.__dict__["new_finding"] = True        # surface escalations
                f.hint = (f.hint + f" escalated from {old_sev}").strip()
                new_findings.append(f)
            elif SEVERITY_ORDER.index(f.severity) < SEVERITY_ORDER.index(old_sev):
                deescalated += 1

    current_keys = {_key(f) for f in findings}
    fixed = len([k for k in baseline.findings if k not in current_keys])
    return new_findings, {
        "baseline": baseline.source,
        "new": len(new_findings),
        "known": known,
        "fixed": fixed,
        "escalated": escalated,
        "deescalated": deescalated,
    }
