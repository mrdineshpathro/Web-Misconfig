"""Finding model and severity scoring.

Every module returns findings in this shape (JSON compatible):

    {
      "id": "HDR-CSP",                 # stable check id (dedup + SQLite primary key part)
      "title": "Missing Content-Security-Policy header",
      "severity": "medium",            # info | low | medium | high | critical
      "category": "headers",           # headers | exposure | cookies | cors | tls | banner | redirect | javascript
      "url": "https://example.com/",
      "evidence": "CSP header absent in response",
      "remediation": "Send a Content-Security-Policy header ...",
      "reference": "https://owasp.org/...",
      "module": "python-headers",      # which module produced it
      "cwe": "CWE-693",
      "cvss": 5.3
    }
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# Numeric weights used for the overall risk score (0-100).
SEVERITY_WEIGHT = {
    "critical": 40,
    "high": 20,
    "medium": 8,
    "low": 3,
    "info": 0,
}

# Terminal colours per severity (ANSI 256 colour codes).
SEVERITY_COLOR = {
    "critical": "\033[38;5;196m",
    "high": "\033[38;5;203m",
    "medium": "\033[38;5;221m",
    "low": "\033[38;5;75m",
    "info": "\033[38;5;245m",
}


@dataclass
class Finding:
    id: str
    title: str
    severity: str = "info"
    category: str = "general"
    url: str = ""
    evidence: str = ""
    remediation: str = ""
    reference: str = ""
    module: str = "python"
    cwe: str = ""
    cvss: Optional[float] = None

    def __post_init__(self):
        sev = (self.severity or "info").lower()
        self.severity = sev if sev in SEVERITY_ORDER else "info"
        self.evidence = _clip(self.evidence, 900)
        self.title = _clip(self.title, 300)

    @property
    def key(self) -> str:
        """Deduplication key: same check on the same URL counts once."""
        return f"{self.id}::{self.url}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _clip(value: str, limit: int) -> str:
    if value is None:
        return ""
    value = str(value).replace("\x00", "")
    return value if len(value) <= limit else value[: limit - 3] + "..."


def normalize(raw: Dict[str, Any], default_module: str = "python",
              default_url: str = "") -> Finding:
    """Build a Finding from a loose dict (e.g. JSON emitted by a subprocess).

    Missing/unknown fields are tolerated: a broken module can never crash the
    scan because of a malformed finding.
    """
    if not isinstance(raw, dict):
        raw = {"title": str(raw)}
    title = raw.get("title") or raw.get("name") or "Unnamed finding"
    fid = raw.get("id") or _slug(title)
    return Finding(
        id=str(fid),
        title=str(title),
        severity=str(raw.get("severity", "info")),
        category=str(raw.get("category", "general")),
        url=str(raw.get("url") or default_url),
        evidence=str(raw.get("evidence", "")),
        remediation=str(raw.get("remediation", "")),
        reference=str(raw.get("reference") or raw.get("references") or ""),
        module=str(raw.get("module") or default_module),
        cwe=str(raw.get("cwe", "")),
        cvss=_as_float(raw.get("cvss")),
    )


def _slug(text: str) -> str:
    out = []
    for ch in text.lower():
        if ch.isalnum():
            out.append(ch)
        elif out and out[-1] != "-":
            out.append("-")
    return "".join(out).strip("-")[:60] or "finding"


def _as_float(value) -> Optional[float]:
    try:
        return float(value) if value is not None and value != "" else None
    except (TypeError, ValueError):
        return None


def dedupe(findings: List[Finding]) -> List[Finding]:
    seen = {}
    for f in findings:
        seen.setdefault(f.key, f)
    return list(seen.values())


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.category, f.title),
    )


def counts(findings: List[Finding]) -> Dict[str, int]:
    out = {sev: 0 for sev in reversed(SEVERITY_ORDER)}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


def risk_score(findings: List[Finding]) -> int:
    """0-100 score: 0 = clean, 100 = everything critical.

    Weighted sum with diminishing returns so a long list of low findings does
    not look worse than a single critical one.
    """
    total = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    if total <= 0:
        return 0
    # saturating curve: score = 100 * (1 - e^(-total/60))
    import math
    return int(round(100 * (1 - math.exp(-total / 60.0))))


def grade(score: int) -> str:
    for limit, letter in ((10, "A"), (25, "B"), (40, "C"), (60, "D"), (80, "E")):
        if score < limit:
            return letter
    return "F"
