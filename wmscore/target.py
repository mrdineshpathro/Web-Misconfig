"""Target parsing / validation and scope rules.

Safety first: the scanner refuses non-HTTP schemes, refuses obvious private /
local targets unless the operator explicitly opts in, and always records the
exact host that was authorised.
"""

import ipaddress
import socket
from dataclasses import dataclass
from typing import Tuple
from urllib.parse import urlsplit, urlunsplit


class TargetError(ValueError):
    """Raised when the target URL is not acceptable."""


@dataclass
class Target:
    raw: str
    scheme: str
    host: str
    port: int
    path: str
    base_url: str          # scheme://host[:port]
    root_url: str          # base_url + "/"
    is_https: bool
    is_ip: bool

    @property
    def netloc(self) -> str:
        return self.base_url.split("://", 1)[1]

    @property
    def sibling_urls(self) -> Tuple[str, str]:
        """(http_url, https_url) for the same host, used by redirect/TLS checks."""
        # Only swap the scheme when the target used a standard web port;
        # otherwise the sibling would be meaningless.
        if self.port not in (80, 443):
            return (self.root_url, self.root_url)
        return (f"http://{self.host}/", f"https://{self.host}/")


def parse_target(url: str) -> Target:
    """Validate and normalise a user supplied URL."""
    if not url or not isinstance(url, str):
        raise TargetError("No URL supplied.")
    url = url.strip()
    if "://" not in url:
        # Bare host: assume http, the scanner will still test https.
        url = "http://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise TargetError(f"Unsupported scheme '{parts.scheme}'. Use http or https only.")
    if not parts.hostname:
        raise TargetError("URL has no host component.")
    host = parts.hostname.lower()
    if " " in host:
        raise TargetError("Host contains spaces - the URL looks malformed.")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise TargetError(f"Invalid port: {exc}") from exc
    if not 0 < port < 65536:
        raise TargetError("Port out of range.")
    if "." not in host and host != "localhost" and not _looks_like_ipv6(host):
        # Single-label hosts are legal in intranets; warn-level, not fatal.
        pass
    is_ip = _is_ip(host)
    path = parts.path or "/"
    netloc = host if port in (80, 443) and _default_port(parts.scheme, port) else f"{host}:{port}"
    base = urlunsplit((parts.scheme, netloc, "", "", ""))
    return Target(
        raw=url,
        scheme=parts.scheme,
        host=host,
        port=port,
        path=path,
        base_url=base,
        root_url=base + "/",
        is_https=parts.scheme == "https",
        is_ip=is_ip,
    )


def _default_port(scheme: str, port: int) -> bool:
    return (scheme == "http" and port == 80) or (scheme == "https" and port == 443)


def _looks_like_ipv6(host: str) -> bool:
    return ":" in host


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_private_host(host: str) -> bool:
    """True for loopback / RFC1918 / link-local / .local / .internal targets."""
    host = host.strip("[]").lower()
    if host in ("localhost", "localhost.localdomain", "ip6-localhost"):
        return True
    if host.endswith((".local", ".internal", ".lan", ".home", ".corp")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast)
    except ValueError:
        pass
    # Resolve once; failure is not an error here (the scan reports it later).
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    return False


def redact_url(url: str) -> str:
    """Drop credentials from a URL before printing/storing it."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if parts.username or parts.password:
        netloc = parts.hostname or ""
        if parts.port:
            netloc += f":{parts.port}"
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return url
