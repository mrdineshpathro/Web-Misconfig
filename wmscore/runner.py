"""Module discovery, compilation on demand and subprocess orchestration.

Contract with every module
--------------------------
* stdin : JSON context (for "service" modules) or nothing (for "probe" modules)
* stdout: ONE JSON object, e.g.
      {"module": "tlscheck", "ok": true, "findings": [ {...}, {...} ]}
  Modules may add extra keys ("data") that the reporter displays verbatim.
* stderr: human readable noise, captured and shown only with --verbose
* exit  : anything non-zero is reported as a warning, never fatal

A module is skipped (with a warning) when its interpreter/compiler is missing
or its binary has not been built. Nothing here can crash the scan: every call
goes through `_run`, which converts any exception into a ModuleResult.error.
"""

import json
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .findings import Finding, normalize
from .target import Target

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULES_DIR = os.path.join(ROOT, "modules")
BUILD = os.path.join(ROOT, "build")


@dataclass
class ModuleSpec:
    name: str
    group: str                     # check category used by --modules
    kind: str                      # "probe" | "service"
    script: str                    # relative path inside modules/
    runtime: str                   # binary needed on PATH ("" = prebuilt native)
    needs_build: bool = False
    build_hint: str = ""
    description: str = ""
    timeout: int = 120
    optional: bool = True


@dataclass
class ModuleResult:
    name: str
    ok: bool = False
    skipped: bool = False
    reason: str = ""
    findings: List[Finding] = field(default_factory=list)
    data: dict = field(default_factory=dict)
    duration: float = 0.0
    stderr: str = ""

    def to_dict(self) -> dict:
        """Serialisable summary for reports (findings are stored separately)."""
        return {
            "name": self.name, "ok": self.ok, "skipped": self.skipped,
            "reason": self.reason, "duration": round(self.duration, 3),
            "finding_count": len(self.findings),
            "finding_ids": [f.id for f in self.findings][:40],
            "data": self.data,
        }


SPECS: Dict[str, ModuleSpec] = {spec.name: spec for spec in [
    ModuleSpec("tlscheck", "tls", "probe", "tlscheck/tlscheck", "rustc",
               True, "make rust  (apt install rustc cargo)",
               "TLS protocol/certificate checker (Rust)"),
    ModuleSpec("pathfinder", "paths", "probe", "pathfinder/pathfinder", "go",
               True, "make go  (apt install golang-go)",
               "Concurrent sensitive-path discovery (Go)"),
    ModuleSpec("timing", "banner", "probe", "timing/timing", "g++",
               True, "make cpp  (apt install build-essential libssl-dev)",
               "Response-timing analyser + header cross-check (C++)"),
    ModuleSpec("portcheck", "ports", "probe", "portcheck/portcheck", "",
               True, "make c  (apt install build-essential)",
               "Open port / banner grabber (C, prebuilt binary)"),
    ModuleSpec("jscheck", "js", "service", "jscheck/jscheck.js", "node",
               False, "", "Source-map & secret detection in public JS (Node.js)"),  # apt: nodejs
    ModuleSpec("robots", "robots", "service", "robots/robots_parser.pl", "perl",
               False, "", "robots.txt / sitemap.xml parser (Perl)"),      # apt: perl libio-socket-ssl-perl
    ModuleSpec("cors", "cors", "service", "cors/cors_check.rb", "ruby",
               False, "", "CORS misconfiguration checker (Ruby)"),        # apt: ruby
    ModuleSpec("php", "php", "service", "php/phpcheck.php", "php",
               False, "", "Exposed phpinfo / debug page check (PHP CLI)"),  # apt: php-cli
    ModuleSpec("ps", "headers", "service", "ps/checks.ps1", "pwsh",
               False, "", "Header checks through PowerShell (pwsh)"),       # optional
]}

# NOTE (v2 plan): these are the groups v1 exposes on the command line. The v2
# roadmap (docs/ROADMAP-v2.md) adds 'confidence', 'cache', 'methods', 'cookies',
# 'metadata' and 'redirects' here and splits checks into safety tiers.
# Convenience aliases for --modules
GROUPS = {
    "all": list(SPECS.keys()),
    "headers": ["ps"],
    "paths": ["pathfinder"],
    "cors": ["cors"],
    "tls": ["tlscheck"],
    "js": ["jscheck"],
    "php": ["php"],
    "robots": ["robots"],
    "banner": ["timing"],
    "ports": ["portcheck"],
}


def resolve_modules(requested: Optional[List[str]]) -> List[str]:
    """Expand --modules values into concrete module names."""
    if not requested:
        return list(SPECS.keys())
    out: List[str] = []
    for item in requested:
        key = item.strip().lower()
        if key in GROUPS:
            out.extend(GROUPS[key])
        elif key in SPECS:
            out.append(key)
        elif key in ("python", "core", "native"):
            continue  # always-on, not a subprocess module
        else:
            raise ValueError(f"Unknown module/group '{item}'. "
                             f"Valid: {', '.join(SPECS)} or {', '.join(GROUPS)}")
    # de-duplicate, keep order
    seen = set()
    return [m for m in out if not (m in seen or seen.add(m))]


def _binary_path(spec: ModuleSpec) -> Optional[str]:
    """Where a compiled artefact lives after `make` (build/ or modules/)."""
    name = os.path.basename(spec.script)
    for cand in (os.path.join(BUILD, name), os.path.join(MODULES_DIR, spec.script)):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    # cargo output
    cargo = os.path.join(MODULES_DIR, "tlscheck", "target", "release", "tlscheck")
    if os.path.isfile(cargo) and os.access(cargo, os.X_OK):
        return cargo
    return None


# Debian/Kali package names for the interpreters, used only in the hints.
APT_HINTS = {
    "jscheck": "nodejs",
    "robots": "perl libio-socket-ssl-perl libjson-pp-perl",
    "cors": "ruby",
    "php": "php-cli php-curl",
    "ps": "powershell (see docs/RUNNING.md)",
}


def module_status(spec: ModuleSpec) -> (bool, str):
    """(available, reason-if-not)."""
    if spec.needs_build:
        path = _binary_path(spec)
        if path:
            return True, ""
        if spec.runtime and not shutil.which(spec.runtime):
            return False, f"toolchain '{spec.runtime}' not installed ({spec.build_hint})"
        return False, f"not built yet - run: {spec.build_hint}"
    if not shutil.which(spec.runtime):
        hint = APT_HINTS.get(spec.name)
        return False, (f"runtime '{spec.runtime}' not installed"
                       + (f"  (apt install {hint})" if hint else ""))
    script = os.path.join(MODULES_DIR, spec.script)
    if not os.path.isfile(script):
        return False, f"script missing: modules/{spec.script}"
    return True, ""


def availability() -> Dict[str, dict]:
    out = {}
    for name, spec in SPECS.items():
        ok, reason = module_status(spec)
        out[name] = {"available": ok, "reason": reason,
                     "group": spec.group, "description": spec.description}
    return out


def _command(spec: ModuleSpec, target: Target) -> Optional[List[str]]:
    if spec.needs_build:
        path = _binary_path(spec)
        return [path, target.root_url] if path else None
    script = os.path.join(MODULES_DIR, spec.script)
    runtime = shutil.which(spec.runtime)
    if not runtime:
        return None
    if spec.name == "php":
        # php CLI: `php script.php` (no shebang)
        return [runtime, script]
    if spec.name == "ps":
        return [runtime, "-NoProfile", "-NonInteractive", "-File", script]
    return [runtime, script]


def _run(cmd: List[str], stdin_data: Optional[str], timeout: int,
         verbose: bool) -> (int, str, str):
    try:
        proc = subprocess.run(
            cmd, input=stdin_data, capture_output=True, text=True,
            timeout=timeout, cwd=ROOT,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except FileNotFoundError as exc:
        return 127, "", f"command not found: {exc}"
    except PermissionError as exc:
        return 126, "", f"permission denied: {exc}"
    except Exception as exc:  # noqa: BLE001 - never let a module kill the scan
        return 1, "", f"{type(exc).__name__}: {exc}"


def _extract_json(stdout: str) -> Optional[dict]:
    """Modules must print JSON, but tolerate leading/trailing noise."""
    text = stdout.strip()
    if not text:
        return None
    for candidate in (text, text[text.find("{"): text.rfind("}") + 1]):
        if not candidate:
            continue
        try:
            data = json.loads(candidate)
            if isinstance(data, dict):
                return data
            if isinstance(data, list):
                return {"findings": data}
        except json.JSONDecodeError:
            continue
    return None


def run_module(spec: ModuleSpec, target: Target, ctx: dict,
               verbose: bool = False) -> ModuleResult:
    import time
    res = ModuleResult(name=spec.name)
    ok, reason = module_status(spec)
    if not ok:
        res.skipped, res.reason = True, reason
        return res
    cmd = _command(spec, target)
    if not cmd:
        res.skipped, res.reason = True, "could not build command line"
        return res

    stdin_data = None
    if spec.kind == "service":
        payload = dict(ctx)
        payload["module"] = spec.name
        stdin_data = json.dumps(payload)

    start = time.monotonic()
    rc, out, err = _run(cmd, stdin_data, spec.timeout, verbose)
    res.duration = time.monotonic() - start
    res.stderr = (err or "").strip()[-2000:]

    data = _extract_json(out)
    if data is None:
        res.reason = (f"no JSON on stdout (exit {rc})"
                      + (f": {res.stderr.splitlines()[-1][:160]}" if res.stderr else ""))
        return res

    res.ok = bool(data.get("ok", True))
    if data.get("error"):
        res.reason = str(data["error"])[:300]
    res.data = {k: v for k, v in data.items() if k not in ("findings", "module")}
    default_url = data.get("target") or target.root_url
    for raw in data.get("findings") or []:
        res.findings.append(normalize(raw, default_module=spec.name,
                                      default_url=default_url))
    # Port checker reports raw ports; translate interesting ones to findings.
    if spec.name == "portcheck":
        res.findings.extend(_ports_to_findings(data, target))
    return res


# port -> (label, severity). Ports not listed are reported as info-level
# "reachable port" only when the port checker says the service greeted us.
ADMIN_PORTS = {
    21: ("FTP", "medium"),
    22: ("SSH", "info"),
    23: ("Telnet", "high"),
    25: ("SMTP", "low"),
    445: ("SMB", "high"),
    1433: ("MSSQL", "high"),
    2375: ("Docker API", "critical"),
    3306: ("MySQL", "high"),
    3389: ("RDP", "medium"),
    5432: ("PostgreSQL", "high"),
    5900: ("VNC", "high"),
    6379: ("Redis", "critical"),
    9200: ("Elasticsearch", "critical"),
    11211: ("Memcached", "high"),
    27017: ("MongoDB", "critical"),
    8080: ("HTTP proxy/app", "info"),
    8443: ("HTTPS app", "info"),
}


def _ports_to_findings(data: dict, target: Target) -> List[Finding]:
    out = []
    for stuck in data.get("ports", []):
        try:
            port = int(stuck.get("port"))
        except (TypeError, ValueError):
            continue
        if not stuck.get("open"):
            continue
        label, sev = ADMIN_PORTS.get(port, (None, "info"))
        if not label:
            continue
        banner = str(stuck.get("banner", ""))[:120]
        out.append(Finding(
            id=f"PORT-{port}", title=f"Administrative port open: {port} ({label})",
            severity=sev, category="exposure", url=f"{target.host}:{port}",
            evidence=f"TCP connect succeeded on port {port}"
                     + (f"; banner: {banner}" if banner else ""),
            remediation=f"Restrict port {port} to trusted networks with a firewall, "
                        f"or bind the service to localhost.",
            module="portcheck", cwe="CWE-284",
        ))
    return out


def run_selected(names: List[str], target: Target, ctx: dict,
                 threads: int = 4, verbose: bool = False,
                 on_result=None) -> List[ModuleResult]:
    """Run modules concurrently; results keep the requested order."""
    specs = [SPECS[n] for n in names if n in SPECS]
    results: Dict[str, ModuleResult] = {}
    lock = threading.Lock()
    sem = threading.Semaphore(max(1, threads))

    def worker(spec: ModuleSpec):
        with sem:
            try:
                res = run_module(spec, target, ctx, verbose)
            except Exception as exc:  # noqa: BLE001
                res = ModuleResult(name=spec.name, ok=False,
                                   reason=f"internal error: {exc}")
        with lock:
            results[spec.name] = res
        if on_result:
            on_result(res)

    threads_list = [threading.Thread(target=worker, args=(s,), daemon=True)
                    for s in specs]
    for t in threads_list:
        t.start()
    # Every worker enforces its own subprocess timeout, so a single generous
    # join deadline is enough; the threads are daemons anyway.
    deadline = max([s.timeout for s in specs], default=60) + 30
    for t in threads_list:
        t.join(deadline)
    return [results.get(s.name) or ModuleResult(name=s.name, skipped=True,
                                               reason="did not finish")
            for s in specs]


def build_all(verbose: bool = True) -> int:
    """Compile every native module via the Makefile (used by install.sh / --build)."""
    make = shutil.which("make")
    if not make:
        print("make not found; install build-essential first", file=sys.stderr)
        return 1
    proc = subprocess.run([make, "all"], cwd=ROOT, text=True)
    return proc.returncode
