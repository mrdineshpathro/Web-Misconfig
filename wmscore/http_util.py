"""Minimal HTTP client on top of the standard library.

Features needed by the scanner:
  * GET/POST/HEAD with custom headers, redirect control and timeout
  * primary + fallback User-Agent (some WAFs 403 a python UA)
  * global rate limiting shared between threads
  * response size caps (never download a whole backup.zip)
  * fail-soft behaviour: connection/TLS errors are returned, not raised

No exploitation: TLS verification is intentionally OFF for benign inspection
(certificate problems are *reported* by the tlscheck module, a scan must not
abort because of them).
"""

import gzip
import http.client
import socket
import ssl
import threading
import time
import zlib
from dataclasses import dataclass, field
from typing import Dict, Optional
from urllib.parse import urljoin, urlsplit

DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0 Safari/537.36 WebMisconfigScanner/1.0 (+authorized-testing)"
)
FALLBACK_UA = "WebMisconfigScanner/1.0 (Kali Linux; authorized-assessment)"

MAX_BODY = 512 * 1024  # never read more than 512 KiB of a body


@dataclass
class RateLimiter:
    """Token-free simple limiter: enforces a minimum interval between starts."""

    rate_per_sec: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _next_allowed: float = 0.0

    def wait(self):
        if self.rate_per_sec <= 0:
            return
        interval = 1.0 / self.rate_per_sec
        with self._lock:
            now = time.monotonic()
            delay = self._next_allowed - now
            if delay > 0:
                time.sleep(delay)
                now = time.monotonic()
            self._next_allowed = now + interval


@dataclass
class Response:
    url: str
    status: int = 0
    reason: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    header_list: list = field(default_factory=list)  # [(name, value)] as sent
    body: bytes = b""
    elapsed: float = 0.0
    error: Optional[str] = None
    redirect_chain: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None and self.status > 0

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def header_values(self, name: str) -> list:
        return [v for (k, v) in self.header_list if k.lower() == name.lower()]

    def text(self) -> str:
        charset = "utf-8"
        ctype = self.header("content-type")
        if "charset=" in ctype:
            charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "status": self.status,
            "reason": self.reason,
            "headers": self.headers,
            "elapsed_ms": round(self.elapsed * 1000, 1),
            "error": self.error,
            "redirect_chain": self.redirect_chain,
        }


class _InsecureAdapter:
    """Creates the connection object for a scheme."""

    def __init__(self, timeout: float, verify: bool = False):
        self.timeout = timeout
        self.ctx = ssl.create_default_context()
        if not verify:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        # Allow legacy TLS versions so weak-protocol findings are observable.
        try:
            self.ctx.minimum_version = ssl.TLSVersion.TLSv1
        except (ValueError, AttributeError):  # OpenSSL built without TLS1.0
            pass

    def connect(self, parts, source_address=None):
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if parts.scheme == "https":
            return http.client.HTTPSConnection(
                host, port, timeout=self.timeout, context=self.ctx,
                source_address=source_address,
            )
        return http.client.HTTPConnection(
            host, port, timeout=self.timeout, source_address=source_address,
        )


class Client:
    """Thread-safe HTTP client with rate limiting and fail-soft semantics."""

    def __init__(self, timeout: float = 10.0, rate_limit: float = 0.0,
                 verify_tls: bool = False, user_agent: str = DEFAULT_UA,
                 verbose: bool = False):
        self.timeout = timeout
        self.limiter = RateLimiter(rate_limit)
        self.verify_tls = verify_tls
        self.ua = user_agent
        self.verbose = verbose
        self._adapter = _InsecureAdapter(timeout, verify_tls)
        self._lock = threading.Lock()
        self.stats = {"requests": 0, "errors": 0, "bytes": 0}

    # -- internal -----------------------------------------------------------
    def _count(self, key, value=1):
        with self._lock:
            self.stats[key] = self.stats.get(key, 0) + value

    @staticmethod
    def _decode_body(raw: bytes, headers: Dict[str, str]) -> bytes:
        enc = headers.get("content-encoding", "").lower()
        try:
            if "gzip" in enc:
                return gzip.decompress(raw)
            if "deflate" in enc:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
        except (OSError, zlib.error):
            return raw
        return raw

    def _once(self, method: str, url: str, headers: Dict[str, str],
              body: Optional[bytes], read_body: bool, max_body: int) -> Response:
        parts = urlsplit(url)
        resp = Response(url=url)
        if parts.scheme not in ("http", "https"):
            resp.error = f"unsupported scheme: {parts.scheme!r}"
            return resp
        start = time.monotonic()
        conn = None
        try:
            self.limiter.wait()
            self._count("requests")
            conn = self._adapter.connect(parts)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            conn.request(method, path, body=body, headers=headers)
            raw = conn.getresponse()
            resp.status = raw.status
            resp.reason = raw.reason
            resp.header_list = raw.getheaders()
            resp.headers = {k.lower(): v for (k, v) in resp.header_list}
            if read_body:
                data = raw.read(max_body)
                resp.body = self._decode_body(data, resp.headers)[:max_body]
                self._count("bytes", len(resp.body))
        except socket.timeout:
            resp.error = "timeout"
        except ssl.SSLError as exc:
            resp.error = f"tls error: {exc.reason or exc}"
        except ConnectionRefusedError:
            resp.error = "connection refused"
        except socket.gaierror as exc:
            resp.error = f"dns error: {exc}"
        except (http.client.HTTPException, OSError) as exc:
            resp.error = f"{type(exc).__name__}: {exc}"
        finally:
            resp.elapsed = time.monotonic() - start
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001 - closing must never raise
                    pass
        if resp.error:
            self._count("errors")
        if self.verbose:
            print(f"    . {method} {url} -> {resp.status or resp.error} "
                  f"({resp.elapsed * 1000:.0f} ms)")
        return resp

    # -- public -------------------------------------------------------------
    def request(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
                body: Optional[bytes] = None, follow_redirects: bool = False,
                read_body: bool = True, max_redirects: int = 5,
                max_body: int = MAX_BODY) -> Response:
        hdrs = {
            "User-Agent": self.ua,
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        if headers:
            hdrs.update(headers)

        resp = self._once(method, url, hdrs, body, read_body, max_body)
        if resp.ok and resp.status in (403, 406, 429) and self.ua != FALLBACK_UA:
            # Retry once with a plain UA: some WAFs only allow "real" clients
            # through, and a blocked probe would produce false "missing" hits.
            hdrs["User-Agent"] = FALLBACK_UA
            retry = self._once(method, url, hdrs, body, read_body, max_body)
            if retry.ok and retry.status not in (403, 406, 429):
                resp = retry
        if not follow_redirects:
            return resp

        chain = [resp.url]
        hops = 0
        while resp.ok and resp.status in (301, 302, 303, 307, 308) and hops < max_redirects:
            location = resp.header("location")
            if not location:
                break
            nxt = urljoin(resp.url, location)
            chain.append(nxt)
            hops += 1
            if hops >= max_redirects:
                break
            resp = self._once("GET", nxt, hdrs, None, read_body, max_body)
        resp.redirect_chain = chain
        return resp

    def get(self, url: str, **kwargs) -> Response:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs) -> Response:
        return self.request("HEAD", url, read_body=False, **kwargs)

    @staticmethod
    def connect_only(url: str, timeout: float = 5.0) -> Response:
        """TCP connect test used by the port check (no HTTP request)."""
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
        resp = Response(url=url)
        start = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                resp.status = 0
                resp.reason = "tcp-open"
        except OSError as exc:
            resp.error = f"{type(exc).__name__}: {exc}"
        resp.elapsed = time.monotonic() - start
        return resp
