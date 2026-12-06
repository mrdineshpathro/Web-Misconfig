"""Kali Linux integration: read-only tools as evidence, never as a scanner.

Public API
----------
``available()``      registry view used by ``--list-kali`` and the report
``plan()``           which tools would run for a profile/tier
``execute()``        run the planned tools and parse their documents
``merge()``          reconcile parsed documents with our findings
``KaliReport``       the ``report.kali`` block (tools, skipped, disagreements)

Design contract
---------------
* Only class 1 (corroborator) and class 2 (discovery) tools exist; offensive
  and host-level tools are in the registry *only* so their refusal is explicit
  and testable.
* Every tool gets a frozen argv from ``policy.TOOLS`` - an operator selects a
  profile name, never flags.
* ``shell=False``, hard timeout, output cap, scrubbed environment (``exec``).
* A tool may corroborate, create from a fixed mapping table, or enrich.
  It may never silently overrule our own finding: disagreements are reported.
"""

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import exec as kali_exec
from . import parsers, policy, reconcile

__all__ = ["available", "plan", "execute", "merge", "KaliReport", "policy",
           "reconcile", "parsers", "kali_exec"]


def available() -> Dict[str, dict]:
    """Registry view: class, tier, install state, argv, why refused."""
    out = {}
    for name in sorted(policy.TOOLS):
        tool = policy.TOOLS[name]
        entry = policy.describe(name)
        entry["installed"] = kali_exec.is_installed(name) if tool.executable else False
        entry["version"] = (kali_exec.version(name) if entry["installed"] else "")
        out[name] = entry
    return out


def plan(profile: str = "standard", discovery: bool = False,
         only: Optional[List[str]] = None) -> Dict[str, List[str]]:
    """Split the requested tools into (will run) and (skipped, with reason)."""
    wanted = list(only) if only else policy.profile_tools(profile, discovery)
    runnable, skipped = [], []
    for name in wanted:
        try:
            tool = policy.require_executable(name)
        except policy.RefusedTool as exc:
            skipped.append({"tool": name, "reason": str(exc), "class": policy.TOOLS[name].klass})
            continue
        if profile not in tool.argv and name not in policy.DISCOVERY_TOOLS:
            skipped.append({"tool": name,
                            "reason": f"no '{profile}' profile for {name}",
                            "class": tool.klass})
            continue
        if not kali_exec.is_installed(name):
            hint = f"  (apt install {tool.package})" if tool.package else ""
            skipped.append({"tool": name, "class": tool.klass,
                            "reason": f"not installed{hint}"})
            continue
        runnable.append(name)
    return {"run": runnable, "skipped": skipped}


@dataclass
class KaliReport:
    profile: str = "standard"
    enabled: bool = False
    discovery: bool = False
    run: List[str] = field(default_factory=list)
    skipped: List[dict] = field(default_factory=list)
    tools: List[dict] = field(default_factory=list)          # ToolRun summaries
    raw_dir: Optional[str] = None
    corroborated: List[str] = field(default_factory=list)
    created: List[str] = field(default_factory=list)
    disagreements: List[dict] = field(default_factory=list)
    tech: Dict[str, str] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    discovered: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "profile": self.profile,
            "discovery": self.discovery,
            "tools_run": list(self.run),
            "tools": list(self.tools),
            "skipped": list(self.skipped),
            "raw_dir": self.raw_dir,
            "corroborated": list(self.corroborated),
            "created": list(self.created),
            "disagreements": list(self.disagreements),
            "tech": dict(self.tech),
            "notes": list(self.notes),
            "discovered": list(self.discovered),
            "errors": list(self.errors),
        }

    def summary_line(self) -> str:
        if not self.enabled:
            return "kali: disabled"
        ran = ", ".join(self.run) or "none"
        return (f"kali[{self.profile}]: ran {ran} · "
                f"{len(self.corroborated)} corroborated · "
                f"{len(self.created)} new · "
                f"{len(self.disagreements)} disagreement(s)")


def execute(target, profile: str = "standard", discovery: bool = False,
            only: Optional[List[str]] = None, timeout: int = 180,
            raw_dir: Optional[str] = None, verbose: bool = False,
            scope_check=None) -> (KaliReport, Dict[str, dict]):
    """Run the planned tools and parse their documents.

    ``scope_check`` is a callable ``url -> bool``; the target is re-checked
    before any tool runs, so a scope mistake cannot leak into a subprocess.
    """
    report = KaliReport(profile=profile, enabled=True, discovery=discovery)
    documents: Dict[str, dict] = {}

    if scope_check is not None and not scope_check(target.root_url):
        report.errors.append(f"target {target.root_url} is outside the authorised scope")
        return report, documents

    report.raw_dir = raw_dir
    selection = plan(profile, discovery, only)
    report.run, report.skipped = selection["run"], selection["skipped"]

    # TLS tools against a plain-HTTP target can only fail: say so once instead
    # of reporting three engine errors that look like integration bugs.
    if getattr(target, "scheme", "https") == "http":
        tls_tools = [n for n in report.run
                     if n in ("openssl", "sslscan", "testssl.sh")]
        if tls_tools:
            report.run = [n for n in report.run if n not in tls_tools]
            report.skipped += [{"tool": n, "class": 1,
                                "reason": "target is plain HTTP - no TLS to check"}
                               for n in tls_tools]
            report.notes.append("TLS corroborators skipped: the target is plain HTTP")
    if not report.run:
        report.notes.append("no Kali tool available for this profile")

    for name in report.run:
        tool = policy.TOOLS[name]
        shape_target = target
        result = kali_exec.run(name, profile, shape_target, timeout=timeout,
                               raw_dir=raw_dir, verbose=verbose)
        report.tools.append(result.to_dict())
        if result.skipped:
            report.skipped.append({"tool": name, "class": tool.klass,
                                   "reason": result.reason})
            continue
        if not result.ok:
            report.errors.append(f"{name}: {result.reason or 'no output'}")
            continue
        document = parsers.parse(tool.parser, result.output)
        if document.get("error"):
            report.errors.append(f"{name}: {document['error']}")
            continue
        document["_raw"] = result.raw_path
        document["_duration"] = round(result.duration, 2)
        document["_argv"] = result.argv
        documents[name] = document
    return report, documents


def merge(report: KaliReport, documents: Dict[str, dict], target,
          findings: List, portcheck_ports=()) -> (KaliReport, List):
    """Reconcile tool documents with our findings. Returns (report, new findings)."""
    created: List = []

    if "nmap" in documents:
        outcome = reconcile.reconcile_nmap(documents["nmap"], target, findings,
                                          portcheck_ports or ())
        report.corroborated += outcome.corroborated
        report.disagreements += outcome.disagreements
        report.notes += outcome.notes
        created += outcome.findings
        report.created += outcome.created

    tls_docs = {k: v for k, v in documents.items()
                if k in ("sslscan", "testssl.sh", "openssl")}
    if tls_docs:
        # engine precedence: the richest tool that actually produced data
        for engine in ("sslscan", "testssl.sh", "openssl"):
            if engine in tls_docs:
                outcome = reconcile.reconcile_tls(engine, tls_docs, target, findings)
                report.corroborated += outcome.corroborated
                report.created += outcome.created
                report.notes += outcome.notes
                report.tech.update(outcome.tech)
                created += outcome.findings
                break

    if "whatweb" in documents:
        outcome = reconcile.reconcile_tech(documents["whatweb"], target)
        report.tech.update(outcome.tech)
        report.created += outcome.created
        created += outcome.findings

    if "nmap-discovery" in documents:
        outcome = reconcile.reconcile_discovery(documents["nmap-discovery"])
        report.notes += outcome.notes
        for host in documents["nmap-discovery"].get("hosts", []):
            for address in host.get("addresses", []):
                if address.get("type") == "ipv4" and address.get("addr"):
                    report.discovered.append(address["addr"])
        report.notes.append(f"{len(report.discovered)} host(s) proposed for review")

    # de-duplicate the created findings by (id, url), keeping our own order
    unique, seen = [], set()
    for finding in created:
        key = (finding.id, finding.url)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return report, unique


def write_discovery(report: KaliReport, path: str) -> Optional[str]:
    """Write proposed targets for the operator to approve (never auto-scanned)."""
    if not report.discovered:
        return None
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    lines = [
        "# Targets discovered by `nmap -sn` and NOT scanned automatically.",
        "# Review this list, delete anything you are not authorised to test,",
        "# then run:  main.py --targets-file " + os.path.basename(path),
        "",
    ] + [f"https://{host}" for host in sorted(set(report.discovered))]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path
