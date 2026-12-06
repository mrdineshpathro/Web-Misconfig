#!/usr/bin/env python3
"""Deliberately misconfigured local web server used by the test suite.

It exists so the scanner can be exercised end to end without touching a real
target. Start it with:

    python3 tests/mock_server.py --port 8080 --https-port 8443

Every vulnerability class the scanner looks for is represented at least once:

  * missing security headers, verbose Server/X-Powered-By banner
  * cookies without Secure/HttpOnly/SameSite
  * CORS wildcard and reflected origin with credentials
  * no HTTP->HTTPS redirect
  * exposed /.git/HEAD, /.env, /backup.zip, /phpinfo.php, /server-status,
    /config.bak, /.DS_Store
  * directory listing on /images/
  * exposed /static/app.js.map plus a fake AWS key in app.js
  * robots.txt advertising /admin/ and /backup/
  * a self-signed certificate for the HTTPS listener (generated on the fly)

Only bind it to 127.0.0.1. Never deploy this file anywhere real.
"""

import argparse
import http.server
import os
import ssl
import subprocess
import sys
import tempfile

PUBLIC_IP_HEADERS = {}


def index_page():
    return b"""<!doctype html>
<html><head><title>Mock Corp Portal</title>
<script src="/static/app.js"></script>
</head><body><h1>Mock Corp Portal</h1>
<p>Nothing to see here. <a href="/admin/">Admin</a></p></body></html>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49 (Debian)"      # deliberately verbose
    sys_version = ""

    # ------------------------------------------------------------------ utils
    def log_message(self, *args):        # keep the test output quiet
        pass

    def _send(self, code, body=b"", ctype="text/html", extra=None, cookies=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Apache/2.4.49 (Debian)")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Access-Control-Allow-Origin", "*")
        for c in cookies or []:
            self.send_header("Set-Cookie", c)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # ----------------------------------------------------------------- routes
    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]

        # --- deliberately reflected CORS when an Origin header is present -----
        origin = self.headers.get("Origin")
        if origin and path == "/api/data":
            body = b'{"ok":true,"secret":"mock"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)

        routes = {
            "/": (200, index_page(), "text/html", None, [
                # insecure cookie: no Secure, no HttpOnly, no SameSite
                "session=mock-session-id; Path=/; Max-Age=3600",
            ]),
            "/index.html": (200, index_page(), "text/html", None, None),
            "/static/app.js": (200, b"""(function(){var k="AKIAIOSFODNN7EXAMPLE";
console.log("boot",k);})();
//# sourceMappingURL=app.js.map
""", "application/javascript", None, None),
            "/static/app.js.map": (200, b'{"version":3,"file":"app.js","sources":["webpack:///./src/main.ts"],"mappings":"AAAA"}',
                                    "application/json", None, None),
            "/.git/HEAD": (200, b"ref: refs/heads/main\n", "text/plain", None, None),
            "/.env": (200, b"APP_ENV=production\nDB_PASSWORD=sup3r-s3cret\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\n",
                      "text/plain", None, None),
            "/backup.zip": (200, b"PK\x03\x04mock-zip-content", "application/zip",
                            {"Content-Disposition": "attachment; filename=backup.zip"}, None),
            "/config.bak": (200, b"<configuration><appSettings><add key=\"db\" value=\"x\"/></appSettings></configuration>",
                            "text/plain", None, None),
            "/.DS_Store": (200, b"\x00\x00\x00\x01Bud1\x00mock", "application/octet-stream", None, None),
            "/server-status": (200, b"<!doctype html><title>Apache Server Status for localhost</title>"
                                     b"<h1>Apache Server Status for localhost</h1>Total Accesses: 42",
                               "text/html", None, None),
            "/phpinfo.php": (200, b"<!doctype html><html><body><div id=\"phpinfo\">"
                                   b"<h1>PHP Version 7.4.3</h1><table><tr><td>Configuration File</td>"
                                   b"<td>/etc/php/7.4/apache2/php.ini</td></tr></table></div></body></html>",
                             "text/html", None, None),
            "/images/": (200, b"<html><head><title>Index of /images/</title></head><body>"
                               b"<h1>Index of /images/</h1><a href=\"../\">Parent Directory</a>"
                               b"<a href=\"logo.png\">logo.png</a></body></html>",
                         "text/html", None, None),
            "/robots.txt": (200, b"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"
                                 b"Sitemap: http://127.0.0.1:%d/sitemap.xml\n" % self.server.server_address[1],
                            "text/plain", None, None),
            "/sitemap.xml": (200, b"<?xml version=\"1.0\"?><urlset><url><loc>http://127.0.0.1/"
                                  b"admin/users</loc></url><url><loc>http://127.0.0.1/</loc></url></urlset>",
                             "application/xml", None, None),
            "/admin/": (200, b"<html><body><h1>Admin</h1></body></html>", "text/html", None, None),
        }

        if path in routes:
            code, body, ctype, extra, cookies = routes[path]
            return self._send(code, body, ctype, extra, cookies)
        return self._send(404, b"<html><body>404 Not Found</body></html>")


def make_self_signed_cert(tmpdir):
    """Generate a throwaway certificate for the HTTPS listener."""
    cert = os.path.join(tmpdir, "cert.pem")
    key = os.path.join(tmpdir, "key.pem")
    try:
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "2",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        ], check=True, capture_output=True)
        return cert, key
    except (OSError, subprocess.CalledProcessError):
        return None, None


def main():
    ap = argparse.ArgumentParser(description="misconfigured mock site (tests only)")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--no-https", action="store_true")
    args = ap.parse_args()

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    servers = [(httpd, "http", args.port)]

    if not args.no_https:
        tmpdir = tempfile.mkdtemp(prefix="wms-mock-certs-")
        cert, key = make_self_signed_cert(tmpdir)
        if cert:
            httpsd = http.server.ThreadingHTTPServer(("127.0.0.1", args.https_port), Handler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            try:                              # allow the TLS 1.0/1.1 probe to be tested
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            except (ValueError, AttributeError):
                pass
            httpsd.socket = ctx.wrap_socket(httpsd.socket, server_side=True)
            servers.append((httpsd, "https", args.https_port))
        else:
            print("[!] openssl unavailable: HTTPS listener disabled", file=sys.stderr)

    for srv, scheme, port in servers:
        import threading
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"[+] mock site listening: {scheme}://127.0.0.1:{port}/", flush=True)

    print("[+] press Ctrl+C to stop", flush=True)
    try:
        import time
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        for srv, _, _ in servers:
            srv.shutdown()
        print("\n[+] stopped")


if __name__ == "__main__":
    main()
