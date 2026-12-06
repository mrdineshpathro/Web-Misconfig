"""Compare two reports: what got fixed, what regressed, what appeared (feature 46).

    wms diff old.json new.json [--format text|markdown|html]

Matching is by (id, url), the same identity the scanner uses everywhere else.
The value is in the *direction*: a report that only lists current state cannot
answer "did last week's fix actually work?".
"""

from typing import Dict, List, Tuple

from .findings import SEVERITY_ORDER


def _index(result: Dict) -> Dict[Tuple[str, str], dict]:
    out = {}
    for f in result.get("findings") or []:
        if f.get("suppressed"):
            continue
        out[(str(f.get("id")), str(f.get("url")))] = f
    return out


def compare(old: Dict, new: Dict) -> Dict:
    before, after = _index(old), _index(new)
    fixed = [before[k] for k in before if k not in after]
    added = [after[k] for k in after if k not in before]
    regressed, improved, unchanged = [], [], 0

    for key in before:
        if key not in after:
            continue
        old_f, new_f = before[key], after[key]
        old_sev = str(old_f.get("severity", "info"))
        new_sev = str(new_f.get("severity", "info"))
        if old_sev in SEVERITY_ORDER and new_sev in SEVERITY_ORDER:
            delta = SEVERITY_ORDER.index(new_sev) - SEVERITY_ORDER.index(old_sev)
            if delta > 0:
                regressed.append({**new_f, "previous_severity": old_sev})
                continue
            if delta < 0:
                improved.append({**new_f, "previous_severity": old_sev})
                continue
        unchanged += 1

    def sev(f: dict) -> int:
        s = str(f.get("severity", "info"))
        return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 0

    return {
        "old_target": (old.get("target") or {}).get("url"),
        "new_target": (new.get("target") or {}).get("url"),
        "old_score": old.get("risk_score"),
        "new_score": new.get("risk_score"),
        "old_grade": old.get("grade"),
        "new_grade": new.get("grade"),
        "fixed": sorted(fixed, key=lambda f: -sev(f)),
        "added": sorted(added, key=lambda f: -sev(f)),
        "regressed": sorted(regressed, key=lambda f: -sev(f)),
        "improved": sorted(improved, key=lambda f: -sev(f)),
        "unchanged": unchanged,
    }


def to_text(delta: Dict) -> str:
    lines = [
        "  REPORT DIFF",
        "  " + "=" * 70,
        f"  from : {delta['old_target']}  (score {delta['old_score']} / {delta['old_grade']})",
        f"  to   : {delta['new_target']}  (score {delta['new_score']} / {delta['new_grade']})",
        "",
        f"  fixed      : {len(delta['fixed'])}",
        f"  added      : {len(delta['added'])}",
        f"  regressed  : {len(delta['regressed'])}",
        f"  improved   : {len(delta['improved'])}",
        f"  unchanged  : {delta['unchanged']}",
        "",
    ]
    for label, key, symbol in (("FIXED", "fixed", "[+]"), ("ADDED", "added", "[!]"),
                               ("REGRESSED", "regressed", "[^]"), ("IMPROVED", "improved", "[-]")):
        entries = delta[key]
        if not entries:
            continue
        lines.append(f"  {label}")
        for f in entries:
            extra = (f" (was {f['previous_severity']})"
                     if f.get("previous_severity") else "")
            lines.append(f"   {symbol} [{f.get('severity')}] {f.get('id')} "
                         f"{f.get('url')}{extra}")
        lines.append("")
    return "\n".join(lines) + "\n"


def to_markdown(delta: Dict) -> str:
    trend = "⬇️ improved" if (delta["new_score"] or 0) < (delta["old_score"] or 0) else (
        "⬆️ worse" if (delta["new_score"] or 0) > (delta["old_score"] or 0) else "➡️ unchanged")
    lines = [
        f"## 🛡️ Scan diff — {trend}",
        "",
        f"| | Before | After |",
        f"|:--|:--|:--|",
        f"| Risk score | {delta['old_score']} ({delta['old_grade']}) | "
        f"{delta['new_score']} ({delta['new_grade']}) |",
        f"| Fixed | — | {len(delta['fixed'])} |",
        f"| Added | — | {len(delta['added'])} |",
        f"| Regressed | — | {len(delta['regressed'])} |",
        f"| Unchanged | — | {delta['unchanged']} |",
        "",
    ]
    for label, key, emoji in (("Fixed", "fixed", "✅"), ("Added", "added", "🆕"),
                              ("Regressed", "regressed", "⚠️"), ("Improved", "improved", "🟢")):
        entries = delta[key]
        if not entries:
            continue
        lines.append(f"### {emoji} {label} ({len(entries)})")
        lines.append("")
        for f in entries:
            extra = f" _(was {f['previous_severity']})_" if f.get("previous_severity") else ""
            lines.append(f"- `{f.get('id')}` **{f.get('severity')}** — {f.get('title')} "
                         f"<{f.get('url')}>{extra}")
        lines.append("")
    return "\n".join(lines) + "\n"
