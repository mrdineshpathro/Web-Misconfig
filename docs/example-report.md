# Web Misconfiguration Report — `https://demo.corp.example/`

**Risk score:** 92/100 (grade **F**) · **Generated:** 2026-01-14T09:12:04Z · **Scanner:** v2.1.0

| Severity | Count |
|:--|--:|
| critical | 0 |
| high | 5 |
| medium | 7 |
| low | 10 |
| info | 2 |

| Confidence | Count |
|:--|--:|
| certain | 10 |
| firm | 11 |
| tentative | 3 |

## Findings

| # | Severity | Confidence | Check | URL |
|--:|:--|:--|:--|:--|
| 1 | high | certain | Cookie 'session' is set over HTTPS without the Secure flag. | `https://demo.corp.example/` |
| 2 | high | certain | nmap confirms reachable MySQL on port 3306 | `https://demo.corp.example/` |
| 3 | high | certain | Obsolete TLS protocol enabled | `https://demo.corp.example/` |
| 4 | high | tentative | Server advertises DELETE in Allow | `https://demo.corp.example/` |
| 5 | high | tentative | Server advertises PUT in Allow | `https://demo.corp.example/` |
| 6 | medium | certain | Cookie 'session' is readable from JavaScript (no HttpOnly). | `https://demo.corp.example/` |
| 7 | medium | certain | Cookie 'session' has no SameSite attribute. | `https://demo.corp.example/` |
| 8 | medium | certain | Directory listing is enabled | `https://demo.corp.example/images/` |
| 9 | medium | certain | Weak TLS cipher suite accepted | `https://demo.corp.example/` |
| 10 | medium | firm | Missing Content-Security-Policy header | `https://demo.corp.example/` |
| 11 | medium | firm | Missing Strict-Transport-Security (HSTS) header | `https://demo.corp.example/` |
| 12 | medium | tentative | Server advertises PATCH in Allow | `https://demo.corp.example/` |
| 13 | low | certain | Verbose server header reveals software version | `https://demo.corp.example/` |
| 14 | low | certain | Verbose x-powered-by header reveals software version | `https://demo.corp.example/` |
| 15 | low | certain | HTML response declares no charset | `https://demo.corp.example/` |
| 16 | low | firm | Authenticated-looking response has no Cache-Control | `https://demo.corp.example/` |
| 17 | low | firm | CORS response does not Vary on Origin | `https://demo.corp.example/` |
| 18 | low | firm | Missing Cross-Origin-Opener-Policy (COOP) | `https://demo.corp.example/` |
| 19 | low | firm | Missing Cross-Origin-Resource-Policy (CORP) | `https://demo.corp.example/` |
| 20 | low | firm | Missing Referrer-Policy header | `https://demo.corp.example/` |
| 21 | low | firm | Missing X-Content-Type-Options: nosniff | `https://demo.corp.example/` |
| 22 | low | firm | Missing X-Frame-Options header | `https://demo.corp.example/` |
| 23 | info | firm | Missing Cross-Origin-Embedder-Policy (COEP) | `https://demo.corp.example/` |
| 24 | info | firm | Missing Permissions-Policy header | `https://demo.corp.example/` |

### 1. Cookie 'session' is set over HTTPS without the Secure flag.

- **id:** `COOKIE-NO-SECURE`  ·  **category:** cookies  ·  **module:** python-core  ·  **tier:** A
- **confidence:** certain — the proof is in the response bytes captured here
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-614 / 6.1
- **evidence:** `Set-Cookie: session=mock-session-id; Path=/; Max-Age=3600`
- **remediation:** Add the Secure attribute so the cookie is never sent over plain HTTP.
- **reference:** https://owasp.org/www-answer/owasp-top-10-2021/

### 2. nmap confirms reachable MySQL on port 3306

- **id:** `KALI-PORT-ADDITIONAL`  ·  **category:** exposure  ·  **module:** kali  ·  **tier:** A
- **confidence:** certain — reported by a Kali tool from the raw document
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-1327 / 7.5
- **evidence:** `nmap: 3306/tcp open (mysql / MySQL 5.7.33) state-reason=syn-ack`
- **remediation:** Restrict port 3306 to the networks that need it (firewall/security group) and require authentication.
- **reference:** https://www.tenable.com/blog/cyber-hygiene-exposed-services

### 3. Obsolete TLS protocol enabled

- **id:** `KALI-TLS-OLD-PROTOCOL`  ·  **category:** tls  ·  **module:** kali  ·  **tier:** A
- **confidence:** certain — reported by a Kali tool from the raw document
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-327 / 7.4
- **evidence:** `sslscan: enabled TLSv1.0, TLSv1.1`
- **remediation:** Disable SSLv3/TLS 1.0/TLS 1.1; allow TLS 1.2+ only (nginx: ssl_protocols TLSv1.2 TLSv1.3).
- **reference:** https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html

### 4. Server advertises DELETE in Allow

- **id:** `METHOD-DELETE`  ·  **category:** methods  ·  **module:** python-core  ·  **tier:** B
- **confidence:** tentative — advertised, not proven - advertising does not mean the method is accepted
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-650 / 7.5
- **evidence:** `OPTIONS returned Access-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH, OPTIONS`
- **remediation:** Only advertise methods the API needs; require authentication for DELETE. Confirm manually before treating this as writable.
- **reference:** https://owasp.org/www-project-secure-headers/

### 5. Server advertises PUT in Allow

- **id:** `METHOD-PUT`  ·  **category:** methods  ·  **module:** python-core  ·  **tier:** B
- **confidence:** tentative — advertised, not proven - advertising does not mean the method is accepted
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-650 / 7.5
- **evidence:** `OPTIONS returned Access-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH, OPTIONS`
- **remediation:** Only advertise methods the API needs; require authentication for PUT. Confirm manually before treating this as writable.
- **reference:** https://owasp.org/www-project-secure-headers/

### 6. Cookie 'session' is readable from JavaScript (no HttpOnly).

- **id:** `COOKIE-NO-HTTPONLY`  ·  **category:** cookies  ·  **module:** python-core  ·  **tier:** A
- **confidence:** certain — the proof is in the response bytes captured here
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-1004 / 4.3
- **evidence:** `Set-Cookie: session=mock-session-id; Path=/; Max-Age=3600`
- **remediation:** Add HttpOnly so XSS cannot steal the session cookie.
- **reference:** https://owasp.org/www-answer/owasp-top-10-2021/

### 7. Cookie 'session' has no SameSite attribute.

- **id:** `COOKIE-NO-SAMESITE`  ·  **category:** cookies  ·  **module:** python-core  ·  **tier:** A
- **confidence:** certain — the proof is in the response bytes captured here
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-1275 / 4.3
- **evidence:** `Set-Cookie: session=mock-session-id; Path=/; Max-Age=3600`
- **remediation:** Add SameSite=Lax (or Strict) to limit cross-site sending.
- **reference:** https://owasp.org/www-answer/owasp-top-10-2021/

### 8. Directory listing is enabled

- **id:** `DIR-LISTING`  ·  **category:** exposure  ·  **module:** python-core  ·  **tier:** A
- **confidence:** certain — the proof is in the response bytes captured here
- **url:** `https://demo.corp.example/images/`
- **cwe / cvss:** CWE-548 / 5.3
- **evidence:** `Apache auto-index page returned HTTP 200 and lists files (signature: 'Index of /').`
- **remediation:** Disable auto-indexing: nginx 'autoindex off;', Apache 'Options -Indexes', IIS 'Directory Browsing: disabled'.
- **reference:** https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration

### 9. Weak TLS cipher suite accepted

- **id:** `KALI-TLS-CIPHER-WEAK`  ·  **category:** tls  ·  **module:** kali  ·  **tier:** A
- **confidence:** certain — reported by a Kali tool from the raw document
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-327 / 5.9
- **evidence:** `sslscan: RC4-SHA, DES-CBC3-SHA`
- **remediation:** Restrict to AEAD suites (ECDHE + AES-GCM/CHACHA20); remove RC4/3DES/DES/NULL/EXPORT/MD5 and anonymous suites.
- **reference:** https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html

### 10. Missing Content-Security-Policy header

- **id:** `HDR-CSP`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-693 / 5.3
- **evidence:** `Response 200 has no 'content-security-policy' header. No CSP means the browser will execute any injected script, turning XSS into full account takeover.`
- **remediation:** Send a Content-Security-Policy such as default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'. Deploy in report-only mode first.
- **reference:** https://owasp.org/www-project-secure-headers/#content-security-policy

### 11. Missing Strict-Transport-Security (HSTS) header

- **id:** `HDR-HSTS`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-319 / 4.8
- **evidence:** `Response 200 has no 'strict-transport-security' header. Without HSTS the first request can be downgraded to plain HTTP and the session hijacked by a network attacker.`
- **remediation:** Send Strict-Transport-Security: max-age=31536000; includeSubDomains; preload on every HTTPS response.
- **reference:** https://owasp.org/www-project-secure-headers/#strict-transport-security

### 12. Server advertises PATCH in Allow

- **id:** `METHOD-PATCH`  ·  **category:** methods  ·  **module:** python-core  ·  **tier:** B
- **confidence:** tentative — advertised, not proven - advertising does not mean the method is accepted
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-650 / 5.3
- **evidence:** `OPTIONS returned Access-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH, OPTIONS`
- **remediation:** Only advertise methods the API needs; require authentication for PATCH. Confirm manually before treating this as writable.
- **reference:** https://owasp.org/www-project-secure-headers/

### 13. Verbose server header reveals software version

- **id:** `BANNER-SERVER`  ·  **category:** banner  ·  **module:** python-core  ·  **tier:** A
- **confidence:** certain — two independent modules agree
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-200 / 5.3
- **evidence:** `server: Apache/2.4.49 (Debian) [confirmed by nmap: nmap version probe: port 443 -> Apache httpd 2.4.49]`
- **remediation:** Suppress version details: Apache ServerTokens Prod / ServerSignature Off, nginx server_tokens off, and remove X-Powered-By.
- **reference:** https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration

### 14. Verbose x-powered-by header reveals software version

- **id:** `BANNER-X-POWERED-BY`  ·  **category:** banner  ·  **module:** python-core  ·  **tier:** A
- **confidence:** certain — the proof is in the response bytes captured here
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-200 / 5.3
- **evidence:** `x-powered-by: PHP/7.4.3`
- **remediation:** Suppress version details: Apache ServerTokens Prod / ServerSignature Off, nginx server_tokens off, and remove X-Powered-By.
- **reference:** https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration

### 15. HTML response declares no charset

- **id:** `CTYPE-NO-CHARSET`  ·  **category:** content  ·  **module:** python-core  ·  **tier:** A
- **confidence:** certain — the proof is in the response bytes captured here
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-436 / 3.7
- **evidence:** `Content-Type: text/html`
- **remediation:** Send 'text/html; charset=utf-8' to avoid encoding-based XSS.
- **reference:** https://owasp.org/www-project-secure-headers/

### 16. Authenticated-looking response has no Cache-Control

- **id:** `CACHE-NO-CONTROL`  ·  **category:** cache  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-525 / 4.3
- **evidence:** `/ returns set-cookie/auth content with no Cache-Control, so a shared proxy may cache it.`
- **remediation:** Send Cache-Control: no-store (or private, max-age=0) on authenticated responses.
- **reference:** https://owasp.org/www-project-secure-headers/

### 17. CORS response does not Vary on Origin

- **id:** `CACHE-VARY-ORIGIN`  ·  **category:** cache  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-525 / 3.1
- **evidence:** `A dynamic Access-Control-Allow-Origin without Vary: Origin can be cached and replayed to another origin.`
- **remediation:** Add Vary: Origin to every CORS response.
- **reference:** https://owasp.org/www-project-secure-headers/

### 18. Missing Cross-Origin-Opener-Policy (COOP)

- **id:** `HDR-COOP`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-693 / 3.1
- **evidence:** `Response 200 has no 'cross-origin-opener-policy'. COOP isolates the browsing context so a hostile page cannot reach into yours through window.opener (XS-Leaks, Spectre mitigations).`
- **remediation:** Cross-Origin-Opener-Policy: same-origin
- **reference:** https://owasp.org/www-project-secure-headers/

### 19. Missing Cross-Origin-Resource-Policy (CORP)

- **id:** `HDR-CORP`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-693 / 3.1
- **evidence:** `Response 200 has no 'cross-origin-resource-policy'. Without CORP your responses can be embedded cross-origin, which enables cross-site leaks and resource abuse.`
- **remediation:** Cross-Origin-Resource-Policy: same-origin (or same-site)
- **reference:** https://owasp.org/www-project-secure-headers/

### 20. Missing Referrer-Policy header

- **id:** `HDR-REFERRER`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-200 / 3.1
- **evidence:** `Response 200 has no 'referrer-policy' header. Full URLs (including tokens in query strings) leak to third parties through the Referer header.`
- **remediation:** Send Referrer-Policy: strict-origin-when-cross-origin.
- **reference:** https://owasp.org/www-project-secure-headers/#referrer-policy

### 21. Missing X-Content-Type-Options: nosniff

- **id:** `HDR-XCTO`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-693 / 3.7
- **evidence:** `Response 200 has no 'x-content-type-options' header. Browsers may MIME-sniff responses, so an uploaded text file can be executed as script.`
- **remediation:** Send X-Content-Type-Options: nosniff.
- **reference:** https://owasp.org/www-project-secure-headers/#x-content-type-options

### 22. Missing X-Frame-Options header

- **id:** `HDR-XFO`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-1021 / 4.3
- **evidence:** `Response 200 has no 'x-frame-options' header. The page can be framed by a third party, enabling clickjacking.`
- **remediation:** Send X-Frame-Options: DENY (or SAMEORIGIN), and keep CSP frame-ancestors as the modern equivalent.
- **reference:** https://owasp.org/www-project-secure-headers/#x-frame-options

### 23. Missing Cross-Origin-Embedder-Policy (COEP)

- **id:** `HDR-COEP`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-693 / 2.0
- **evidence:** `Response 200 has no 'cross-origin-embedder-policy'. COEP is required for cross-origin isolation. It is only needed for pages that use SharedArrayBuffer or high-resolution timers.`
- **remediation:** Cross-Origin-Embedder-Policy: require-corp (only if you need isolation)
- **reference:** https://owasp.org/www-project-secure-headers/

### 24. Missing Permissions-Policy header

- **id:** `HDR-PERMISSIONS`  ·  **category:** headers  ·  **module:** python-core  ·  **tier:** A
- **confidence:** firm — single observation - re-run or corroborate to upgrade
- **url:** `https://demo.corp.example/`
- **cwe / cvss:** CWE-693 / 2.0
- **evidence:** `Response 200 has no 'permissions-policy' header. Powerful browser features (camera, geolocation, microphone) stay available to embedded content.`
- **remediation:** Send Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=().
- **reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy

---
_Generated by WebMisconfigurationScanner — authorized testing only._
