"""Safe subprocess execution for third-party tools.

Everything that can go wrong here has already gone wrong in someone else's
scanner, so each failure mode is handled explicitly:

* **No shell.** ``subprocess.run(list, shell=False)`` always. There is no code
  path in this package that builds a command string.
* **Frozen argv.** The caller passes a *profile*, never flags: the argv comes
  from ``policy.TOOLS`` with placeholders substituted.
* **Timeout.** A hanging tool is killed and reported, never waited on.
* **Output cap.** A tool that floods stdout is truncated (8 MiB) instead of
  exhausting memory.
* **Environment scrub.** The child gets a minimal env: PATH, HOME, LANG, TMPDIR.
  No credentials, proxies or ``LD_PRELOAD`` inherited by accident.
* **Command echo.** The exact argv is returned so reports and ``--verbose`` can
  show what was executed. Transparency is part of the safety model.
"""

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from . import policy

MAX_OUTPUT = 8 * 1024 * 1024        # 8 MiB
DEFAULT_TIMEOUT = 180


@dataclass
class ToolRun:
    tool: str
    ok: bool = False
    skipped: bool = False
    reason: str = ""
    argv: List[str] = field(default_factory=list)
    output: str = ""                 # raw XML/JSON/text the parser consumes
    stderr: str = ""
    returncode: Optional[int] = None
    duration: float = 0.0
    truncated: bool = False
    raw_path: Optional[str] = None
    shape: str = "hostport"          # hostport | url | cidr | host

    def to_dict(self) -> dict:
        return {
            "tool": self.tool, "ok": self.ok, "skipped": self.skipped,
            "reason": self.reason, "argv": list(self.argv),
            "returncode": self.returncode, "duration": round(self.duration, 3),
            "bytes": len(self.output), "truncated": self.truncated,
            "raw": self.raw_path,
        }


def tool_path(name: str) -> Optional[str]:
    """Resolve a tool to an executable path (testssl.sh ships as testssl.sh)."""
    if name == "testssl.sh":
        for candidate in ("testssl.sh", "testssl"):
            found = shutil.which(candidate)
            if found:
                return found
        return None
    return shutil.which(name)


def is_installed(name: str) -> bool:
    return tool_path(name) is not None


def _clean_env() -> Dict[str, str]:
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["TERM"] = "dumb"          # no ANSI escape sequences in the output
    return env


def _shape_values(target, shape: str) -> Dict[str, str]:
    parts = urlsplit(target.root_url)
    host = target.host
    default_port = 443 if target.scheme == "https" else 80
    port = target.port or default_port
    values = {
        "{target}": target.root_url,
        "{url}": target.root_url,
        "{host}": host,
        "{port}": str(port),
        "{hostport}": f"{host}:{port}",
        "{cidr}": f"{host}/32",
    }
    if parts.username or parts.password:
        # never leak credentials embedded in a URL to a third-party tool
        values["{target}"] = f"{parts.scheme}://{host}/"
        values["{url}"] = values["{target}"]
    return values


def build_argv(name: str, profile: str, target, out_path: str = "") -> List[str]:
    """Render the frozen argv for (tool, profile). Placeholders are replaced."""
    tool = policy.require_executable(name)
    if profile not in tool.argv:
        raise policy.RefusedTool(
            f"{name} has no '{profile}' profile (available: {', '.join(tool.profiles())})")
    values = _shape_values(target, "hostport")
    values["{out}"] = out_path or "/tmp/wms-kali-out"
    rendered = []
    for token in tool.argv[profile]:
        # substitute only the placeholders this token actually uses: a profile
        # that never writes a file must not need an {out} value.
        out_token = token
        for key, value in values.items():
            if key in out_token:
                out_token = out_token.replace(key, value)
        rendered.append(out_token)
    return rendered


def run(name: str, profile: str, target, timeout: int = DEFAULT_TIMEOUT,
        raw_dir: Optional[str] = None, verbose: bool = False) -> ToolRun:
    """Execute one allow-listed tool. Never raises for tool-side failures."""
    result = ToolRun(tool=name)

    try:
        tool = policy.require_executable(name)          # gate #1: class allow-list
    except policy.RefusedTool as exc:
        result.skipped, result.reason = True, str(exc)
        return result

    path = tool_path(name)
    if not path:
        hint = f"  (apt install {tool.package})" if tool.package else ""
        result.skipped = True
        result.reason = f"'{name}' not installed{hint}"
        return result

    tmpdir = None
    out_path = ""
    try:
        if tool.output == "file":
            tmpdir = tempfile.mkdtemp(prefix="wms-kali-")
            out_path = os.path.join(tmpdir, f"{name}.{tool.extension}")

        argv = [path] + build_argv(name, profile, target, out_path)
        result.argv = list(argv)
        if verbose:
            print(f"    kali[{name}] {' '.join(argv)}")

        started = time.monotonic()
        payload, stderr_text, returncode, truncated, timed_out = _spawn(
            argv, timeout=max(5, int(timeout)), cwd=tmpdir)
        result.duration = time.monotonic() - started
        result.returncode = returncode
        result.truncated = truncated
        result.stderr = stderr_text[-4000:]
        if timed_out:
            result.returncode = 124            # canonical timeout code, not -SIGKILL
            result.reason = f"timeout after {timeout}s"
            result.output = payload[:MAX_OUTPUT]
            return result
        proc = _Completed(returncode, payload, stderr_text)
        result.duration = time.monotonic() - started
        result.returncode = proc.returncode

        payload = proc.stdout or ""
        if tool.output == "file":
            try:
                with open(out_path, encoding="utf-8", errors="replace") as fh:
                    payload = fh.read(MAX_OUTPUT + 1)
            except OSError:
                payload = proc.stdout or ""
                if not payload.strip():
                    result.reason = ("tool produced no output file "
                                     f"(exit {proc.returncode})")
                    result.stderr = (proc.stderr or "")[-2000:]
                    return result

        if len(payload) > MAX_OUTPUT:
            payload = payload[:MAX_OUTPUT]
            result.truncated = True
        result.output = payload
        result.stderr = (proc.stderr or "")[-4000:]

        if result.stderr and verbose:
            print(f"    kali[{name}] stderr: {result.stderr.splitlines()[-1][:160]}")

        # Keep the raw document: a reviewer must be able to read what the tool
        # said, not just our interpretation of it.
        if raw_dir and payload.strip():
            os.makedirs(raw_dir, exist_ok=True)
            stamp = time.strftime("%Y%m%dT%H%M%S")
            raw_path = os.path.join(raw_dir, f"{name}-{stamp}.{tool.extension}")
            try:
                with open(raw_path, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                result.raw_path = raw_path
            except OSError as exc:
                result.stderr += f"\n[cannot save raw output: {exc}]"

        result.ok = bool(payload.strip())
        if not result.ok:
            result.reason = f"no output (exit {proc.returncode})"
        return result
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)



class _Completed:
    """Minimal shim so the rest of run() reads like the subprocess version."""

    def __init__(self, returncode: int, stdout: str, stderr: str):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _spawn(argv: List[str], timeout: int, cwd: Optional[str] = None):
    """Run argv with capped, streaming stdout/stderr.

    ``subprocess.run(capture_output=True)`` buffers everything *before* we can
    look at it, so a tool that prints infinitely (or a misconfigured parser)
    would exhaust memory. Here two reader threads keep at most
    ``MAX_OUTPUT`` bytes; when the cap is hit the child is killed immediately.
    """
    import threading

    proc = subprocess.Popen(          # list argv, no shell
        argv, shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_clean_env(),
        cwd=cwd,
    )
    out_chunks: List[str] = []
    err_chunks: List[str] = []
    state = {"bytes": 0, "truncated": False}

    def read_stdout():
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            if state["bytes"] + len(chunk) > MAX_OUTPUT:
                room = max(0, MAX_OUTPUT - state["bytes"])
                out_chunks.append(chunk[:room].decode("utf-8", "replace"))
                state["bytes"] = MAX_OUTPUT
                state["truncated"] = True
                try:
                    proc.kill()          # stop the flood at the source
                except OSError:
                    pass
                break
            state["bytes"] += len(chunk)
            out_chunks.append(chunk.decode("utf-8", "replace"))

    def read_stderr():
        assert proc.stderr is not None
        total = 0
        while True:
            chunk = proc.stderr.read(8192)
            if not chunk:
                break
            if total < 64 * 1024:        # stderr only needs a tail
                err_chunks.append(chunk.decode("utf-8", "replace"))
                total += len(chunk)

    threads = [threading.Thread(target=read_stdout, daemon=True),
               threading.Thread(target=read_stderr, daemon=True)]
    for thread in threads:
        thread.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
    for thread in threads:
        thread.join(timeout=5)
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass

    return ("".join(out_chunks), "".join(err_chunks), proc.returncode,
            state["truncated"], timed_out)


def version(name: str, timeout: int = 10) -> str:
    """Best-effort version string for the report header."""
    path = tool_path(name)
    if not path:
        return ""
    flag = {"nmap": "-version", "openssl": "version"}.get(name, "--version")
    try:
        proc = subprocess.run([path, flag], shell=False, capture_output=True,
                              text=True, timeout=timeout, env=_clean_env(),
                              errors="replace")
        first = (proc.stdout or proc.stderr or "").strip().splitlines()
        return first[0][:120] if first else ""
    except (subprocess.SubprocessError, OSError):
        return ""
