# Module reference

Every module is a separate program. `main.py` runs it as a subprocess,
hands it the scan context (JSON on stdin for "service" modules, a URL argument
for native binaries) and reads back **one JSON object**. A missing interpreter,
a compiler that is not installed, a crash, a timeout or garbage output degrade
to a warning — never to an aborted scan.

## The JSON contract

```json
{
  "module": "timing",
  "ok": true,
  "target": "https://example.com",
  "data": { "...": "module specific, shown in the report" },
  "findings": [
    {
      "id": "HDR-CSP",
      "title": "Missing Content-Security-Policy header",
      "severity": "medium",
      "category": "headers",
      "url": "https://example.com/",
      "evidence": "header absent in response 200",
      "remediation": "Send a CSP ...",
      "reference": "https://owasp.org/...",
      "cwe": "CWE-693",
      "cvss": 5.3
    }
  ]
}
```

* `severity` ∈ `info | low | medium | high | critical` (anything else → `info`).
* `id` + `url` is the de-duplication key: two modules reporting the same
  problem on the same URL collapse into one finding.
* Extra top-level keys are ignored; extra keys inside `data` are shown in the
  report unchanged.

## Context handed to service modules

```json
{
  "module": "cors",
  "target": "https://example.com/",
  "host": "example.com",
  "port": 443,
  "scheme": "https",
  "path": "/",
  "timeout": 10.0,
  "threads": 8,
  "rate_limit": 20.0,
  "user_agent": "Mozilla/5.0 ... WebMisconfigScanner/1.0",
  "verify_tls": false,
  "verbose": false,
  "sibling": { "http": "http://example.com/", "https": "https://example.com/" }
}
```

---

## `portcheck` — C (`modules/portcheck/portcheck.c`)

Non-blocking connect to 25 common ports, all polled together, optional banner
read (350 ms) for services that greet first.

```bash
make c
PORTCHECK_PORTS=80,443,8080 PORTCHECK_TIMEOUT_MS=2000 ./build/portcheck https://example.com
```

Environment: `PORTCHECK_PORTS` (csv), `PORTCHECK_TIMEOUT_MS` (100–30000),
`PORTCHECK_BANNERS=0` to skip banner reads. `main.py` maps open administrative
ports to findings (Redis/MongoDB/Elasticsearch = critical, MySQL/PostgreSQL =
high, …).

## `timing` — C++ (`modules/timing/timing.cpp`)

Measures TCP connect, TLS handshake and time-to-first-byte over N samples
(mean, p95, jitter) and re-checks the security headers with an independent
client. Flags highly variable timing (possible WAF/rate limiter or a
time-based side channel) and very slow responses.

```bash
make cpp                                # uses libssl-dev when present
echo '{"target":"https://example.com","samples":3,"timeout":10}' | ./build/timing
./build/timing https://example.com 3    # CLI fallback
```

Built without `libssl-dev`, HTTPS targets answer with an explanatory,
non-fatal JSON error; HTTP timing keeps working.

## `pathfinder` — Go (`modules/pathfinder/pathfinder.go`)

45 well-known sensitive paths, 16 goroutines, two random-path probes first to
fingerprint soft-404s (catch-all SPA routers), then content confirmation per
file type (`.git/HEAD` must start with `ref:`, `.env` must contain `KEY=VALUE`
lines, archives must start with `PK`, …).

```bash
make go
echo '{"target":"https://example.com","threads":16,"timeout":8}' | ./build/pathfinder
```

Reads at most 64 KiB per path and never downloads a whole archive.

## `tlscheck` — Rust (`modules/tlscheck/tlscheck.rs`)

Zero-dependency TLS prober: a hand-written ClientHello per protocol version
(1.0/1.1/1.2/1.3) plus a DER walker for the certificate (validity window, SANs,
self-signed, key bits, signature algorithm). Findings: weak protocol accepted,
expired/soon-expiring certificate, self-signed, weak key, SHA-1 signature.

```bash
make rust                 # rustc -O (or cargo build --release)
echo '{"target":"https://example.com"}' | ./build/tlscheck
```

## `jscheck` — Node.js (`modules/jscheck/jscheck.js`)

Finds `<script src>` bundles, fetches `<bundle>.js.map` and any
`sourceMappingURL`, and scans JavaScript text for high-confidence secrets (AWS,
Google, Stripe live, Slack, GitHub, private keys, JWTs, credentials in URLs).
Secrets are **redacted** in the output. Requires Node ≥ 18 (global `fetch`).

## `banner` — NASM (`modules/banner/banner.asm`)

Prints the project banner using raw `write`/`open`/`close`/`exit` syscalls
(no libc, static, ~9 KB after `ld`).

```bash
make asm                  # nasm -f elf64 + ld
./build/banner            # plain
./build/banner --json     # {"banner":"..."}
./build/banner --file /tmp/banner.txt
```

`modules/banner/banner.sh` prints the identical text when `nasm` is absent;
`tools/check_banner.sh` and `tests/check_modules.sh` verify the equality.

## `robots` — Perl (`modules/robots/robots_parser.pl`)

Parses `robots.txt`, advertises sensitive `Disallow`/`Allow` paths (admin,
backup, config, staging, API), counts sitemaps, parses `sitemap.xml`
(entry count, off-host URLs, sensitive URLs) and checks
`/.well-known/security.txt`. HTTPS needs `libio-socket-ssl-perl`; HTTP works
with core Perl only.

## `cors` — Ruby (`modules/cors/cors_check.rb`)

Sends `OPTIONS` preflight and `GET` with attacker `Origin` values
(`https://evil-attacker.example`, `null`) and inspects the CORS headers:
wildcard, reflected origin (with/without credentials), missing
`Vary: Origin`, dangerous preflight methods, `Access-Control-Allow-Headers: *`
with credentials.

## `php` — PHP (`modules/php/phpcheck.php`)

Requests the usual phpinfo/debug page names and confirms the page content
(phpinfo table, Whoops handler, `SQLSTATE[`, fatal error text) — a friendly
404 that returns HTTP 200 is not a finding. Uses `curl` when available and
falls back to `file_get_contents`.

## `ps` — PowerShell (`modules/ps/checks.ps1`)

Second, independent implementation of the header/cookie checks via `pwsh`. It
intentionally emits the same finding ids as the Python core, so agreeing
results collapse into one finding and disagreeing results stay visible in the
report's module table.

```bash
echo '{"target":"https://example.com"}' | \
  pwsh -NoProfile -NonInteractive -File modules/ps/checks.ps1
```

Always call it with `-File` (a here-string pipe without `-File` is read as
commands, not as program input).

---

## Adding a module

1. Write the program, make it print one JSON object (see the contract above).
2. Add a `ModuleSpec` to `SPECS` in `wmscore/runner.py`:

```python
ModuleSpec(
    "mycheck",                  # name used by --modules
    "paths",                    # group
    "service",                  # "service" (stdin JSON) or "probe" (URL arg)
    "mycheck/mycheck.py",       # path inside modules/
    "python3",                  # runtime that must exist on PATH
    needs_build=False,          # True for compiled artefacts
    build_hint="",              # shown when the toolchain is missing
    description="What it does",
    timeout=120,
)
```

3. If the module is not interpreted, add a target to the `Makefile` that
   writes its binary to `build/` — `runner._binary_path()` looks there first.
4. Run `python3 main.py --list-modules` (it must show `READY`) and
   `./tests/check_modules.sh live` to validate the contract.

---

## v2: optional finding fields

Two extra fields are accepted (both optional) and one is computed:

| Field | Type | Meaning |
|:--|:--|:--|
| `confidence` | `certain` · `firm` · `tentative` | how strongly the observation is proven. Omit it and the core assigns one from the check family (`COOKIE-*`, `ERROR-*`, `BANNER-*`, `CTYPE-*` → `certain`; absence-claims such as `HDR-*` → `firm`; timing/soft-404 → `tentative`). Behind a detected CDN/WAF, header findings are downgraded to `tentative` regardless. |
| `tier` | `A` · `B` · `C` | safety tier. Default `A`. A module that probes methods or enumerates beyond the page must declare `B` so it is only run when `--active` is passed. |
| `hint` | string | one line explaining the confidence, printed by `--explain` and shown in the report. |

```json
{
  "id": "MY-CHECK-1",
  "title": "Something looks wrong",
  "severity": "medium",
  "category": "headers",
  "url": "https://example.com/",
  "evidence": "what was observed",
  "remediation": "how to fix it",
  "reference": "https://owasp.org/...",
  "cwe": "CWE-693",
  "cvss": 5.3,
  "confidence": "firm",
  "tier": "A",
  "hint": "header absent in a single response"
}
```

**Contract rules that v2 did not change**

* stdout carries exactly one JSON object — nothing else (logs go to stderr).
* unknown severities collapse to `info`; a missing `id` or `title` drops the finding.
* findings are de-duplicated by `id + url`, merging evidence and upgrading
  confidence when two modules agree (`[confirmed by <module>]`).
* a non-zero exit, a timeout or unparsable output becomes a **warning**, never
  a fatal error.

**Adding a check to the catalogue.** Any new id must appear in
`rules/catalogue.json`; run `make catalogue` (and `python3 tools/build_catalogue.py
--check` in CI will fail if you forget).

---

## Kali tools are not modules (and that is deliberate)

`wmscore/kali/` is a *separate* layer, not an entry in `SPECS`. Modules are
first-party code that emits findings; Kali tools are third-party binaries whose
output we parse and reconcile. Keeping them apart means:

* the module contract (one JSON object on stdout, graceful skip) stays simple;
* `main.py --list-modules` never implies that `nmap` is bundled;
* the policy gate (class 1/2 only, frozen argv, `shell=False`) has a single
  place to live and a single place to test.

A finding produced by the Kali layer carries `module: "kali"` and, when it
corroborates ours, the literal text `[confirmed by <tool>: …]` inside
`evidence`. That string is what `confidence.corroboration_degree()` counts, and
what the report's "Corroboration" line summarises.

**Add a Kali tool** (see `docs/KALI.md` §7): one `Tool` entry with frozen argv,
one pure parser, one fixed mapping table in `reconcile.py`, one fixture and one
test. Nothing that needs free-text flags will pass the policy test.
