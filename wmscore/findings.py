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
      "cvss": 5.3,
      "confidence": "firm",            # v2: certain | firm | tentative
      "tier": "A",                     # v2: A passive | B active | C third-party
      "hint": "",                      # v2: why the confidence is what it is
      "evidence_id": null,             # v2: link into the evidence bundle
      "suppressed": false              # v2: matched a suppression rule
    }
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# v2 safety tiers (docs/ROADMAP-v2.md §2). A = passive and always on,
# B = active probes (needs --active), C = third-party lookups (needs --authz-file).
TIERS = ["A", "B", "C"]

# v2 confidence ladder. A finding that cannot be re-proved should never be
# reported as "certain" - that is what separates an audit from a guess.
CONFIDENCE_ORDER = ["tentative", "firm", "certain"]
CONFIDENCE_WEIGHT = {"certain": 1.0, "firm": 0.75, "tentative": 0.4}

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
    # ---- v2 ----
    confidence: str = "firm"
    tier: str = "A"
    hint: str = ""
    evidence_id: Optional[str] = None
    suppressed: bool = False
    suppression_reason: str = ""

    def __post_init__(self):
        sev = (self.severity or "info").lower()
        self.severity = sev if sev in SEVERITY_ORDER else "info"
        conf = (self.confidence or "firm").lower()
        self.confidence = conf if conf in CONFIDENCE_ORDER else "firm"
        tier = (self.tier or "A").upper()
        self.tier = tier if tier in TIERS else "A"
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
        confidence=str(raw.get("confidence", "firm")),
        tier=str(raw.get("tier", "A")),
        hint=str(raw.get("hint", "")),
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
    """Collapse identical (id, url) findings.

    When two modules report the same check, the merged finding keeps the higher
    confidence and appends the other module's evidence, so cross-checks
    (e.g. python-core + pwsh + C++) make a finding *stronger* instead of
    producing duplicates.
    """
    merged: Dict[str, Finding] = {}
    for f in findings:
        other = merged.get(f.key)
        if other is None:
            merged[f.key] = f
            continue
        if CONFIDENCE_ORDER.index(f.confidence) > CONFIDENCE_ORDER.index(other.confidence):
            other.confidence = f.confidence
            other.hint = f.hint or other.hint
        if f.module != other.module and f.module not in other.evidence:
            other.evidence = (other.evidence + f" [confirmed by {f.module}]")[:900]
        if (f.cvss or 0) > (other.cvss or 0):
            other.cvss = f.cvss
    return list(merged.values())


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Stable, total ordering (v2 feature 1).

    Severity desc, then confidence desc, then category, id, url and title - so
    two runs over the same target produce byte-identical reports.
    """
    return sorted(
        findings,
        key=lambda f: (
            -SEVERITY_ORDER.index(f.severity),
            -CONFIDENCE_ORDER.index(f.confidence),
            f.category,
            f.id,
            f.url,
            f.title,
        ),
    )


def counts(findings: List[Finding]) -> Dict[str, int]:
    """Severity histogram. Suppressed findings are excluded (v2)."""
    out = {sev: 0 for sev in reversed(SEVERITY_ORDER)}
    for f in findings:
        if f.suppressed:
            continue
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


def confidence_counts(findings: List[Finding]) -> Dict[str, int]:
    out = {c: 0 for c in reversed(CONFIDENCE_ORDER)}
    for f in findings:
        if f.suppressed:
            continue
        out[f.confidence] = out.get(f.confidence, 0) + 1
    return out


def tier_counts(findings: List[Finding]) -> Dict[str, int]:
    out = {t: 0 for t in TIERS}
    for f in findings:
        if f.suppressed:
            continue
        out[f.tier] = out.get(f.tier, 0) + 1
    return out


def risk_score(findings: List[Finding]) -> int:
    """0-100 score: 0 = clean, 100 = everything critical.

    Weighted sum with diminishing returns so a long list of low findings does
    not look worse than a single critical one. v2 weights each finding by its
    confidence and ignores suppressed ones, so a "tentative" soft-404 guess
    cannot inflate the score.
    """
    active = [f for f in findings if not f.suppressed]
    total = sum(
        SEVERITY_WEIGHT.get(f.severity, 0) * CONFIDENCE_WEIGHT.get(f.confidence, 1.0)
        for f in active
    )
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
