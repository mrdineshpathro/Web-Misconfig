"""Report generation: TEXT, JSON and HTML (self-contained, no CDN assets)."""

import html
import json
import os
import time
from typing import Dict, List

from . import TOOL_NAME, __version__
from .banner import BANNER_ART
from .findings import (Finding, confidence_counts, counts, grade, risk_score,
                       sort_findings, tier_counts, SEVERITY_ORDER)
from .logo import square_icon_svg

DISCLAIMER = (
    "This report was produced by an automated, non-destructive scanner and "
    "contains only configuration observations. It is not proof of absence of "
    "other vulnerabilities. Scanning must only be performed against systems "
    "you own or have explicit written permission to test."
)


def build_result(target, findings: List[Finding], modules: List[dict],
                 meta: Dict) -> Dict:
    """Single in-memory result object shared by all three writers."""
    findings = sort_findings(findings)
    score = risk_score(findings)
    return {
        "schema": "wms/report/2",
        "tool": TOOL_NAME,
        "version": __version__,
        "author": "mrdineshpathro",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": {
            "url": target.root_url,
            "scheme": target.scheme,
            "host": target.host,
            "port": target.port,
        },
        "authorization": meta.get("authorization", ""),
        "risk_score": score,
        "grade": grade(score),
        "summary": counts(findings),
        "confidence_summary": confidence_counts(findings),
        "tier_summary": tier_counts(findings),
        "scope": meta.get("scope"),
        "suppression": meta.get("suppression"),
        "baseline": meta.get("baseline"),
        "edge": meta.get("edge"),
        "profile": meta.get("profile"),
        "evidence_dir": meta.get("evidence_dir"),
        "kali": meta.get("kali"),
        "corroboration": meta.get("corroboration"),
        "stats": meta.get("stats", {}),
        "duration_seconds": round(meta.get("duration", 0.0), 2),
        "modules": modules,
        "findings": [f.to_dict() for f in findings],
        "banner": BANNER_ART,
        "disclaimer": meta.get("disclaimer", DISCLAIMER),
        "db": meta.get("db"),
        "scan_id": meta.get("scan_id"),
    }


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def to_json(result: Dict) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# TEXT
# ---------------------------------------------------------------------------
_SEV_LABEL = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED ]",
              "low": "[LOW ]", "info": "[INFO]"}


def to_text(result: Dict, color: bool = False) -> str:
    from .banner import (BOLD, CYAN, GREEN, RED, RESET, YELLOW, BLUE)
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)
    sev_color = {"critical": RED, "high": RED, "medium": YELLOW,
                 "low": BLUE, "info": CYAN}
    lines = []
    lines.append(result["banner"])
    lines.append("")
    lines.append(c(BOLD, "SCAN REPORT"))
    lines.append("=" * 74)
    lines.append(f"Target          : {result['target']['url']}")
    lines.append(f"Started         : {result.get('started_at', result['generated_at'])}")
    lines.append(f"Finished        : {result['generated_at']}")
    lines.append(f"Duration        : {result['duration_seconds']} s")
    lines.append(f"Authorization   : {result['authorization']}")
    lines.append(f"Risk score      : {result['risk_score']}/100  (grade {result['grade']})")
    if result.get("db"):
        lines.append(f"Stored in       : {result['db']} (scan_id={result.get('scan_id')})")
    edge = result.get("edge") or {}
    if edge.get("detected"):
        lines.append(f"Edge/stack      : {', '.join(edge['detected'])}")
    kali = result.get("kali") or {}
    if kali.get("enabled"):
        ran = ", ".join(kali.get("tools_run") or []) or "none"
        lines.append(f"Kali cross-check: {ran} (profile {kali.get('profile')})")
        if kali.get("corroborated"):
            lines.append(f"  corroborated : {len(kali['corroborated'])} finding(s)")
        if kali.get("disagreements"):
            lines.append(f"  disagreements: {len(kali['disagreements'])} "
                         f"(see the DISAGREEMENTS section)")
        if kali.get("errors"):
            lines.append(f"  tool errors  : {len(kali['errors'])} (see kali.errors)")
        if kali.get("discovered"):
            lines.append(f"  discovered   : {len(kali['discovered'])} host(s) proposed, "
                         f"not scanned")
        for entry in kali.get("skipped") or []:
            lines.append(f"  skipped      : {entry.get('tool')} - {entry.get('reason')}")
    baseline = result.get("baseline") or {}
    if baseline.get("baseline"):
        lines.append(f"Baseline        : {baseline['new']} new, {baseline['known']} known, "
                     f"{baseline['fixed']} fixed vs {os.path.basename(str(baseline['baseline']))}")
    lines.append("")
    lines.append("SUMMARY BY SEVERITY")
    lines.append("-" * 74)
    for sev in reversed(SEVERITY_ORDER):
        lines.append(f"  {_SEV_LABEL[sev]} {result['summary'].get(sev, 0):>4}")
    total = len(result["findings"])
    lines.append(f"  TOTAL FINDINGS {total:>46}")
    conf = result.get("confidence_summary") or {}
    if conf:
        lines.append(f"  confidence: {conf.get('certain', 0)} certain / "
                     f"{conf.get('firm', 0)} firm / {conf.get('tentative', 0)} tentative")
    suppressed = [f for f in result["findings"] if f.get("suppressed")]
    if suppressed:
        lines.append(f"  suppressed : {len(suppressed)} finding(s) hidden by policy")
    lines.append("")

    lines.append("MODULES")
    lines.append("-" * 74)
    for m in result["modules"]:
        if m.get("skipped"):
            status = c(YELLOW, f"SKIPPED  ({m.get('reason', '')})")
        elif m.get("ok"):
            status = c(GREEN, f"OK       {m.get('finding_count', 0)} finding(s), "
                              f"{m.get('duration', 0)}s")
        else:
            status = c(RED, f"FAILED   ({m.get('reason', 'unknown')})")
        lines.append(f"  {m['name']:<12} {status}")
    lines.append("")

    if result["findings"]:
        lines.append("FINDINGS (sorted by severity)")
        lines.append("=" * 74)
        for i, f in enumerate(result["findings"], 1):
            sev = f["severity"]
            head = f"{_SEV_LABEL.get(sev, '[INFO]')} {i}. {f['title']}"
            lines.append(c(sev_color.get(sev, ""), head))
            flag = " [NEW]" if f.get("new_finding") and result.get("baseline", {}).get("baseline") else ""
            lines.append(c(BOLD, f"     id       : {f['id']}  ({f['category']}, module {f['module']})"
                                f"  confidence={f.get('confidence', 'firm')} tier={f.get('tier', 'A')}{flag}"))
            lines.append(f"     url      : {f['url']}")
            if f.get("evidence"):
                lines.append(f"     evidence : {f['evidence']}")
            if f.get("remediation"):
                lines.append(f"     fix      : {f['remediation']}")
            if f.get("reference"):
                lines.append(f"     ref      : {f['reference']}")
            if f.get("cwe") or f.get("cvss"):
                lines.append(f"     cwe/cvss : {f.get('cwe') or '-'} / {f.get('cvss') or '-'}")
            if f.get("hint"):
                lines.append(f"     hint     : {f['hint']}")
            if f.get("suppressed"):
                lines.append(c(YELLOW, f"     SUPPRESSED: {f.get('suppression_reason', '')}"))
            lines.append("")
        hidden = [f for f in result["findings"] if f.get("suppressed")]
        if hidden:
            lines.append("SUPPRESSED BY POLICY (excluded from the score)")
            lines.append("-" * 74)
            for f in hidden:
                lines.append(f"  [HIDDEN] {f['id']}  {f['title']}")
                lines.append(f"           reason: {f.get('suppression_reason', '')}")
            lines.append("")
    else:
        lines.append(c(GREEN, "No findings. The tested configuration looks clean."))
        lines.append("")

    lines.append("-" * 74)
    kali = result.get("kali") or {}
    if kali.get("disagreements"):
        lines.append("DISAGREEMENTS (our engine vs Kali tooling - both answers shown)")
        lines.append("-" * 74)
        for item in kali["disagreements"]:
            lines.append(f"  topic      : {item.get('topic')}")
            lines.append(f"  our view   : {item.get('ours')}")
            lines.append(f"  tool view  : {item.get('nmap') or item.get('tool')}")
            lines.append(f"  detail     : {item.get('detail')}")
            lines.append("")
    lines.append("DISCLAIMER")
    corr = result.get("corroboration")
    if corr and corr != "none":
        lines.append(f"Corroboration   : {corr}")
    lines.append(result.get("disclaimer") or result["disclaimer"])
    lines.append("")
    lines.append("Made by mrdineshpathro | https://github.com/mrdineshpathro")
    lines.append("Instagram: https://www.instagram.com/mr_dineshpatro | "
                 "Buy Me a Coffee: buymeacoffee.com/mrdineshpathro")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
def to_html(result: Dict) -> str:
    e = html.escape
    sev_colors = {"critical": "#ff3b5c", "high": "#ff6b6b", "medium": "#ffc857",
                  "low": "#00d4ff", "info": "#8aa0b6"}
    icon = square_icon_svg(1024)

    def sev_badge(sev: str) -> str:
        return (f'<span class="badge" style="--c:{sev_colors.get(sev, "#8aa0b6")}">'
                f'{e(sev.upper())}</span>')

    cards = []
    for f in result["findings"]:
        cards.append(f"""
      <article class="card" data-sev="{e(f['severity'])}"{' style="opacity:.55"' if f.get('suppressed') else ''}>
        <header>
          {sev_badge(f['severity'])}
          <h3>{e(f['title'])}</h3>
          <span class="chip conf-{e(f.get('confidence', 'firm'))}">{e(f.get('confidence', 'firm'))}</span>
          <span class="chip">tier {e(f.get('tier', 'A'))}</span>
          <span class="chip">{e(f['category'])}</span>
          <span class="chip">{e(f['module'])}</span>
          {'<span class="chip new">NEW</span>' if f.get('new_finding') and result.get('baseline', {}).get('baseline') else ''}
          {'<span class="chip supp">suppressed</span>' if f.get('suppressed') else ''}
        </header>
        <p class="url">{e(f['url'])}</p>
        <dl>
          <dt>Evidence</dt><dd><code>{e(f['evidence'])}</code></dd>
          <dt>Remediation</dt><dd>{e(f['remediation'])}</dd>
          {f'<dt>Reference</dt><dd><a href="{e(f["reference"])}" rel="noreferrer noopener" target="_blank">{e(f["reference"])}</a></dd>' if f.get('reference') else ''}
          <dt>Identifiers</dt><dd>{e(f.get('cwe') or '-')} &middot; CVSS {e(str(f.get('cvss') or '-'))}</dd>
          {f'<dt>Why {e(f.get("confidence", ""))}</dt><dd>{e(f["hint"])}</dd>' if f.get('hint') else ''}
          {f'<dt>Suppressed</dt><dd>{e(f.get("suppression_reason", ""))}</dd>' if f.get('suppressed') else ''}
          {f'<dt>Evidence bundle</dt><dd><code>{e(f["evidence_id"])}</code></dd>' if f.get('evidence_id') else ''}
        </dl>
      </article>""")

    module_rows = []
    for m in result["modules"]:
        if m.get("skipped"):
            state = f'<span class="warn">skipped</span> &middot; {e(m.get("reason", ""))}'
        elif m.get("ok"):
            state = (f'<span class="ok">ok</span> &middot; '
                     f'{m.get("finding_count", 0)} finding(s), {m.get("duration", 0)} s')
        else:
            state = f'<span class="bad">failed</span> &middot; {e(m.get("reason", ""))}'
        module_rows.append(
            f"<tr><td><code>{e(m['name'])}</code></td><td>{state}</td></tr>")

    summary = result["summary"]
    max_count = max(1, max(summary.get(s, 0) for s in SEVERITY_ORDER))
    bars = []
    for sev in reversed(SEVERITY_ORDER):
        n = summary.get(sev, 0)
        width = int(100 * n / max_count) if max_count else 0
        bars.append(
            f'<div class="bar-row"><span class="bar-label">{e(sev)}</span>'
            f'<span class="bar-track"><span class="bar-fill" '
            f'style="width:{width}%;background:{sev_colors[sev]}"></span></span>'
            f'<span class="bar-num">{n}</span></div>')

    score = result["risk_score"]
    score_color = "#00ff9c" if score < 26 else "#ffc857" if score < 61 else "#ff3b5c"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Misconfiguration Report - {e(result['target']['host'])}</title>
<style>
  :root {{ --navy:#0a1220; --navy2:#0f1b2d; --line:#1e3350;
           --green:#00ff9c; --cyan:#00d4ff; --text:#dbe9f6; --muted:#8aa0b6; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--navy); color:var(--text);
         font:15px/1.6 "Segoe UI",system-ui,-apple-system,sans-serif; }}
  .wrap {{ max-width:1040px; margin:0 auto; padding:32px 20px 64px; }}
  header.hero {{ display:flex; gap:22px; align-items:center; flex-wrap:wrap;
       border:1px solid var(--line); border-radius:18px; padding:22px;
       background:linear-gradient(125deg,#0f1f33,#0a1220 60%); }}
  header.hero svg {{ width:118px; height:118px; flex:0 0 auto; }}
  h1 {{ font-size:1.55rem; margin:0 0 4px; letter-spacing:.5px; }}
  .sub {{ color:var(--muted); font-size:.9rem; }}
  .sub a {{ color:var(--cyan); }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr));
           gap:16px; margin:22px 0; }}
  .panel {{ border:1px solid var(--line); border-radius:14px; padding:16px 18px;
            background:var(--navy2); }}
  .panel h2 {{ font-size:.78rem; text-transform:uppercase; letter-spacing:1.4px;
               color:var(--muted); margin:0 0 10px; }}
  .score {{ font-size:2.6rem; font-weight:800; line-height:1; color:{score_color}; }}
  .grade {{ font-size:.95rem; color:var(--muted); }}
  .chip.conf-certain {{ color:#00ff9c; border-color:#00ff9c55; }}
  .chip.conf-firm {{ color:#00d4ff; border-color:#00d4ff55; }}
  .chip.conf-tentative {{ color:#ffc857; border-color:#ffc85755; }}
  .chip.new {{ color:#0b0f14; background:#00ff9c; border-color:#00ff9c; font-weight:700; }}
  .chip.supp {{ color:#ffc857; border-color:#ffc85755; }}
  .bar-row {{ display:flex; align-items:center; gap:10px; margin:6px 0; font-size:.85rem; }}
  .bar-label {{ width:70px; color:var(--muted); text-transform:capitalize; }}
  .bar-track {{ flex:1; height:9px; background:#0b1727; border-radius:6px; overflow:hidden; }}
  .bar-fill {{ display:block; height:100%; border-radius:6px; }}
  .bar-num {{ width:26px; text-align:right; font-variant-numeric:tabular-nums; }}
  table {{ width:100%; border-collapse:collapse; font-size:.88rem; }}
  td {{ padding:6px 4px; border-bottom:1px solid #132239; vertical-align:top; }}
  .ok {{ color:var(--green); }} .warn {{ color:#ffc857; }} .bad {{ color:#ff6b6b; }}
  .card {{ border:1px solid var(--line); border-left:4px solid var(--c,#8aa0b6);
           border-radius:12px; padding:16px 18px; margin:14px 0;
           background:var(--navy2); }}
  .card[data-sev=critical] {{ --c:#ff3b5c; }} .card[data-sev=high] {{ --c:#ff6b6b; }}
  .card[data-sev=medium] {{ --c:#ffc857; }} .card[data-sev=low] {{ --c:#00d4ff; }}
  .card[data-sev=info] {{ --c:#8aa0b6; }}
  .card header {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .card h3 {{ font-size:1rem; margin:0; flex:1 1 320px; }}
  .badge {{ font-size:.68rem; font-weight:800; letter-spacing:1px; padding:3px 8px;
            border-radius:999px; color:var(--c); border:1px solid var(--c); }}
  .chip {{ font-size:.68rem; color:var(--muted); border:1px solid var(--line);
           padding:2px 8px; border-radius:999px; }}
  .url {{ font-family:"DejaVu Sans Mono",monospace; font-size:.8rem;
          color:var(--cyan); word-break:break-all; margin:8px 0; }}
  dl {{ display:grid; grid-template-columns:120px 1fr; gap:6px 14px; margin:12px 0 0; }}
  dt {{ color:var(--muted); font-size:.8rem; text-transform:uppercase; letter-spacing:.6px; }}
  dd {{ margin:0; font-size:.9rem; }}
  code {{ font-family:"DejaVu Sans Mono",monospace; font-size:.82rem;
          background:#0b1727; padding:2px 6px; border-radius:5px; }}
  .filters {{ display:flex; gap:8px; flex-wrap:wrap; margin:18px 0 6px; }}
  .filters button {{ background:var(--navy2); color:var(--text); border:1px solid var(--line);
       border-radius:999px; padding:6px 14px; cursor:pointer; font-size:.82rem; }}
  .filters button.active {{ border-color:var(--green); color:var(--green); }}
  footer {{ margin-top:38px; border-top:1px solid var(--line); padding-top:18px;
            color:var(--muted); font-size:.8rem; }}
  pre.banner {{ background:#081120; border:1px solid var(--line); border-radius:12px;
       padding:14px 16px; overflow:auto; color:var(--green);
       font-family:"DejaVu Sans Mono",monospace; font-size:.78rem; }}
  @media print {{ body {{ background:#fff; color:#111; }}
    .panel,.card,header.hero {{ background:#fff; border-color:#ccc; }}
    .filters {{ display:none; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    {icon}
    <div>
      <h1>Web Misconfiguration Scanner &mdash; Report</h1>
      <div class="sub">
        Target <strong>{e(result['target']['url'])}</strong><br>
        Generated {e(result['generated_at'])} &middot; v{e(result['version'])}<br>
        by <a href="https://github.com/mrdineshpathro" target="_blank" rel="noreferrer noopener">mrdineshpathro</a>
        &middot; <a href="https://www.instagram.com/mr_dineshpatro" target="_blank" rel="noreferrer noopener">Instagram</a>
        &middot; <a href="https://buymeacoffee.com/mrdineshpathro" target="_blank" rel="noreferrer noopener">Buy Me a Coffee</a>
      </div>
    </div>
  </header>

  <div class="grid">
    <div class="panel"><h2>Risk score</h2>
      <div class="score">{score}</div>
      <div class="grade">out of 100 &middot; grade <strong>{e(result['grade'])}</strong></div>
    </div>
    <div class="panel"><h2>Findings</h2>
      <div class="score" style="color:var(--cyan)">{len(result['findings'])}</div>
      <div class="grade">{summary.get('critical',0)} critical &middot;
        {summary.get('high',0)} high &middot; {summary.get('medium',0)} medium</div>
      <div class="grade">{result.get('confidence_summary', {}).get('certain',0)} certain &middot;
        {result.get('confidence_summary', {}).get('firm',0)} firm &middot;
        {result.get('confidence_summary', {}).get('tentative',0)} tentative</div>
    </div>
    <div class="panel"><h2>Scan</h2>
      <div class="grade">
        Duration {result['duration_seconds']} s<br>
        Authorization: {e(result['authorization'] or 'n/a')}<br>
        DB scan id: {e(str(result.get('scan_id') or 'not stored'))}
      </div>
    </div>
  </div>

  <div class="grid">
    <div class="panel"><h2>Severity distribution</h2>{''.join(bars)}</div>
    <div class="panel"><h2>Modules</h2><table>{''.join(module_rows)}</table></div>
  </div>

  <h2 style="font-size:1rem;letter-spacing:1px;margin-top:30px">FINDINGS</h2>
  <div class="filters">
    <button class="active" data-f="all">All ({len(result['findings'])})</button>
    <button data-f="critical">Critical ({summary.get('critical',0)})</button>
    <button data-f="high">High ({summary.get('high',0)})</button>
    <button data-f="medium">Medium ({summary.get('medium',0)})</button>
    <button data-f="low">Low ({summary.get('low',0)})</button>
    <button data-f="info">Info ({summary.get('info',0)})</button>
  </div>
  {''.join(cards) if cards else '<p class="ok">No findings were detected.</p>'}

  <h2 style="font-size:1rem;letter-spacing:1px;margin-top:30px">TOOL BANNER</h2>
  <pre class="banner">{e(result['banner'])}</pre>

  <footer>
    <strong>Disclaimer.</strong> {e(result['disclaimer'])}<br><br>
    {f'<strong>Kali cross-check.</strong> ' + e(', '.join(result['kali'].get('tools_run') or [])) + f" (profile {e(str(result['kali'].get('profile')))}) &middot; " + str(len(result['kali'].get('corroborated') or [])) + " corroborated &middot; " + str(len(result['kali'].get('disagreements') or [])) + " disagreement(s)<br><br>" if (result.get('kali') or {}).get('enabled') else ''}
    {f"<strong>Open disagreements.</strong> " + e('; '.join(d.get('detail','') for d in result['kali']['disagreements'])) + "<br><br>" if (result.get('kali') or {}).get('disagreements') else ''}
    Made by mrdineshpathro &middot;
    <a href="https://github.com/mrdineshpathro">GitHub</a> &middot;
    <a href="https://www.instagram.com/mr_dineshpatro">Instagram</a> &middot;
    <a href="https://buymeacoffee.com/mrdineshpathro">Buy Me a Coffee</a>
  </footer>
</div>
<script>
  // Pure client-side severity filter (works offline, no dependencies).
  const buttons = document.querySelectorAll('.filters button');
  buttons.forEach(btn => btn.addEventListener('click', () => {{
    buttons.forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const want = btn.dataset.f;
    document.querySelectorAll('.card').forEach(card => {{
      card.style.display = (want === 'all' || card.dataset.sev === want) ? '' : 'none';
    }});
  }}));
</script>
</body>
</html>
"""


def write_report(result: Dict, output_path: str) -> str:
    """Write TXT/JSON/HTML based on the file extension. Returns the path."""
    ext = os.path.splitext(output_path)[1].lower()
    if ext == ".json":
        content = to_json(result)
    elif ext in (".html", ".htm"):
        content = to_html(result)
    else:
        if ext not in (".txt", ".text", ""):
            raise ValueError(f"Unsupported report extension '{ext}'. Use .txt, .json or .html")
        content = to_text(result)
    parent = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return output_path
