"""Kali tool policy: what may run, with which arguments, under which tier.

This module is the single place that decides whether a third-party tool is
allowed to execute. Three rules, all enforced here and all tested:

1. **Only class 1 (corroborator) and class 2 (discovery) tools exist.** Class 4
   (offensive) and class 5 (host-level) tools are listed only so that the
   refusal is explicit and testable - they have no argv and can never run.
2. **argv is frozen.** An operator selects a *profile name*; they cannot append
   flags. That removes the whole category of "someone passed --script vuln".
3. **Tier gate.** Class 1 needs ``--kali``; class 2 additionally needs
   ``--active``, because discovery touches more than the one URL you typed.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

# Kali Linux classes. Anything not 1 or 2 is documentation, not functionality.
CLASS_LABEL = {
    1: "corroborator",
    2: "discovery",
    3: "verifier (manual only)",
    4: "offensive (never)",
    5: "host-level (never)",
}

EXECUTABLE_CLASSES = (1, 2)


class RefusedTool(PermissionError):
    """Raised when a tool may not be executed by this scanner."""


@dataclass
class Tool:
    name: str
    klass: int
    tier: str                       # "A" or "B"
    argv: Dict[str, List[str]]      # profile -> argv template
    parser: str
    output: str = "stdout"          # "stdout" | "file"
    extension: str = "txt"
    produces: tuple = ()            # finding ids this tool may create/merge
    reason: str = ""                # why a class 4/5 tool is refused
    package: str = ""               # apt package for the hint
    timeout: int = 180
    default_profile: Optional[str] = None

    @property
    def executable(self) -> bool:
        return self.klass in EXECUTABLE_CLASSES and bool(self.argv)

    def profiles(self) -> List[str]:
        return sorted(self.argv)


def _nmap_profiles(cap: str = "{target}") -> Dict[str, List[str]]:
    """Deliberately gentle: -T2/-T3, -Pn, TCP only.

    -T4/-T5 and -sU (UDP) are absent on purpose - they are the two classic ways
    a "safe" scan takes a production service down. No --script either: HTTP
    script probes belong to the discovery profile below, and nothing here runs
    NSE categories such as vuln/exploit/brute.
    """
    return {
        "quick": ["-Pn", "-T3", "--top-ports", "20", "-oX", "-", cap],
        "standard": ["-Pn", "-T3", "-sV", "--version-light",
                     "--top-ports", "100", "-oX", "-", cap],
        "deep": ["-Pn", "-T2", "-sV", "--version-light",
                 "--top-ports", "1000", "-oX", "-", cap],
    }


TOOLS: Dict[str, Tool] = {tool.name: tool for tool in [
    Tool(
        name="nmap", klass=1, tier="A",
        argv=_nmap_profiles(),
        parser="nmap_xml", output="stdout", extension="xml",
        produces=("PORT-OPEN", "BANNER-SERVER", "KALI-PORT-ADDITIONAL"),
        package="nmap",
    ),
    Tool(
        name="sslscan", klass=1, tier="A",
        argv={
            "quick": ["--no-colour", "--xml={out}", "--no-ciphersuites", "{hostport}"],
            "standard": ["--no-colour", "--xml={out}", "{hostport}"],
            "deep": ["--no-colour", "--xml={out}", "--show-certificate",
                     "--no-ciphersuites", "{hostport}"],
        },
        parser="sslscan_xml", output="file", extension="xml",
        produces=("TLS-NEGOTIATED-OLD", "KALI-TLS-CIPHER-WEAK", "TLS-CERT-EXPIRED",
                  "TLS-CERT-SELF-SIGNED", "TLS-CERT-WEAK-KEY"),
        package="sslscan",
    ),
    Tool(
        name="testssl.sh", klass=1, tier="A",
        argv={
            "deep": ["--quiet", "--jsonfile={out}", "--color", "0",
                     "--severity", "LOW", "{hostport}"],
        },
        parser="testssl_json", output="file", extension="json",
        produces=("KALI-TLS-GRADE", "TLS-NEGOTIATED-OLD", "KALI-TLS-CIPHER-WEAK"),
        package="testssl.sh",
    ),
    Tool(
        name="openssl", klass=1, tier="A",
        argv={
            "quick": ["s_client", "-connect", "{hostport}", "-servername", "{host}",
                      "-brief"],
            "standard": ["s_client", "-connect", "{hostport}", "-servername", "{host}",
                         "-brief"],
            "deep": ["s_client", "-connect", "{hostport}", "-servername", "{host}",
                     "-brief", "-showcerts"],
        },
        parser="openssl_txt", output="stdout", extension="txt",
        produces=("TLS-CERT-EXPIRED", "TLS-CERT-SELF-SIGNED", "TLS-NEGOTIATED-OLD"),
        package="openssl",
    ),
    Tool(
        name="whatweb", klass=2, tier="B",
        argv={
            "quick": ["--no-errors", "--log-json={out}", "--user-agent",
                      "WebMisconfigurationScanner/kali", "{url}"],
            "standard": ["--no-errors", "--log-json={out}", "--user-agent",
                         "WebMisconfigurationScanner/kali", "{url}"],
            "deep": ["--no-errors", "--log-json={out}", "--user-agent",
                     "WebMisconfigurationScanner/kali", "--aggression", "1",
                     "{url}"],
        },
        parser="whatweb_json", output="file", extension="json",
        produces=("KALI-TECH-DETECTED",),
        package="whatweb",
    ),
    Tool(
        name="nmap-discovery", klass=2, tier="B",
        argv={
            "quick": ["-sn", "-T3", "-oX", "-", "{cidr}"],
            "standard": ["-sn", "-T3", "-oX", "-", "{cidr}"],
            "deep": ["-sn", "-T3", "-oX", "-", "{cidr}"],
        },
        parser="nmap_xml", output="stdout", extension="xml",
        produces=("KALI-HOST-DISCOVERED",),
        package="nmap",
    ),
    # ---- refused by design: kept here so the refusal is auditable ----------
    Tool(name="sqlmap", klass=4, tier="-", argv={}, parser="",
         reason="exploitation tool - out of scope by charter"),
    Tool(name="nikto", klass=3, tier="-", argv={}, parser="",
         reason="documented manual verifier only: it throws thousands of "
                "payload requests and cannot prove what it flags"),
    Tool(name="nuclei", klass=3, tier="-", argv={}, parser="",
         reason="payload-template scanner - manual verification only"),
    Tool(name="gobuster", klass=3, tier="-", argv={}, parser="",
         reason="brute force - our pathfinder uses a fixed, auditable list"),
    Tool(name="ffuf", klass=3, tier="-", argv={}, parser="",
         reason="brute force - manual verification only"),
    Tool(name="wpscan", klass=4, tier="-", argv={}, parser="",
         reason="credential attacks - out of scope by charter"),
    Tool(name="hydra", klass=4, tier="-", argv={}, parser="",
         reason="credential attacks - out of scope by charter"),
    Tool(name="metasploit", klass=4, tier="-", argv={}, parser="",
         reason="exploitation framework - out of scope by charter"),
    Tool(name="responder", klass=5, tier="-", argv={}, parser="",
         reason="host-level network attack - never run by a scanner"),
    Tool(name="aircrack-ng", klass=5, tier="-", argv={}, parser="",
         reason="host-level wireless attack - never run by a scanner"),
]}


# Profiles: which class-1 tools run at each level. Discovery (class 2) is
# always opt-in separately so it can never happen because of a typo.
PROFILES: Dict[str, List[str]] = {
    "quick": ["openssl", "sslscan"],
    "standard": ["openssl", "sslscan", "nmap"],
    "deep": ["openssl", "sslscan", "testssl.sh", "nmap"],
}
DISCOVERY_TOOLS = ["whatweb", "nmap-discovery"]


def get(name: str) -> Tool:
    try:
        return TOOLS[name]
    except KeyError:
        raise RefusedTool(f"unknown tool {name!r} - not in the registry")


def require_executable(name: str) -> Tool:
    """Return the tool or raise - the single gate every call must pass."""
    tool = get(name)
    if not tool.executable:
        raise RefusedTool(
            f"{name} is class {tool.klass} ({CLASS_LABEL.get(tool.klass, '?')}) "
            f"and is never executed by this scanner"
            + (f": {tool.reason}" if tool.reason else ""))
    return tool


def profile_tools(profile: str = "standard", discovery: bool = False) -> List[str]:
    if profile not in PROFILES:
        raise ValueError(f"unknown kali profile {profile!r} "
                         f"(choose from {', '.join(sorted(PROFILES))})")
    names = list(PROFILES[profile])
    if discovery:
        names += DISCOVERY_TOOLS
    return names


def executable_registry() -> Dict[str, Tool]:
    """The tools that can actually run - the audited surface area."""
    return {n: t for n, t in TOOLS.items() if t.executable}


def describe(name: str) -> dict:
    tool = get(name)
    return {
        "name": tool.name,
        "class": tool.klass,
        "class_label": CLASS_LABEL.get(tool.klass, "?"),
        "tier": tool.tier,
        "executable": tool.executable,
        "profiles": tool.profiles(),
        "argv": {p: list(a) for p, a in tool.argv.items()},
        "produces": list(tool.produces),
        "package": tool.package,
        "reason": tool.reason,
    }
