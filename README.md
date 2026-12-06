```
==========================================
  WEB MISCONFIGURATION SCANNER
  Made by: mrdineshpathro
  GitHub:        https://github.com/mrdineshpathro
  Instagram:     https://www.instagram.com/mr_dineshpatro
  Buy Me a Coffee: buymeacoffee.com/mrdineshpathro
==========================================
```

<p align="center">
  <img src="logo/logo-4k.png" alt="Web Misconfiguration Scanner logo" width="240">
</p>

<p align="center">
  <code>python3</code> · <code>C</code> · <code>C++</code> · <code>Go</code> ·
  <code>Rust</code> · <code>Node.js</code> · <code>NASM</code> ·
  <code>SQL</code> · <code>Perl</code> · <code>Ruby</code> · <code>PHP</code> ·
  <code>PowerShell</code> · <code>Bash</code>
</p>

# WebMisconfigurationScanner

A modular web **misconfiguration** scanner for Kali Linux, written in **eleven
languages** on purpose: each module does the job its language is best at, and
every one of them speaks the same JSON contract. Safe, non-destructive checks
only — status codes, headers and TLS handshakes. Nothing is exploited, nothing
is brute-forced, nothing is uploaded.

> ### ⚠️ Authorized testing only
> Use this tool **only** against systems you own or have explicit written
> permission to test. Unauthorized scanning is illegal in most countries and
> violates most terms of service. The scanner refuses to start until you
> confirm authorization (interactive `yes` prompt or `--i-have-permission`).
> The full text is in [docs/DISCLAIMER.md](docs/DISCLAIMER.md).

---

## Table of contents

1. [Why eleven languages](#why-eleven-languages)
2. [What it checks](#what-it-checks)
3. [Requirements](#requirements)
4. [Installation on Kali Linux (step by step)](#installation-on-kali-linux-step-by-step)
   — the long-form walkthrough is in [docs/RUNNING.md](docs/RUNNING.md)
5. [Usage](#usage)
6. [CLI reference](#cli-reference)
7. [Reports](#reports)
8. [Storing results in SQLite](#storing-results-in-sqlite)
9. [Project layout](#project-layout)
10. [Module contract (write your own module)](#module-contract-write-your-own-module)
11. [Testing](#testing)
12. [Troubleshooting](#troubleshooting)
13. [Legal disclaimer](#legal-disclaimer)

---

## Why eleven languages

| Language | File | Job | Why this language |
|---|---|---|---|
| **Bash** | `install.sh` | installs packages, builds modules, creates the `webmisconfig` launcher | native to Kali, apt-first |
| **Python 3** | `main.py`, `wmscore/` | CLI, orchestration, report writers (TEXT/JSON/HTML), SQLite | readable, zero-dependency stdlib HTTP and reporting |
| **C** | `modules/portcheck/portcheck.c` | non-blocking port + banner grab | raw sockets, one `poll()` for every port |
| **C++** | `modules/timing/timing.cpp` | response-timing analysis, TLS handshake timing | precise `steady_clock` measurement |
| **Go** | `modules/pathfinder/pathfinder.go` | concurrent sensitive-path discovery | goroutines + soft-404 fingerprinting |
| **Rust** | `modules/tlscheck/tlscheck.rs` | TLS versions, certificate expiry, weak keys | memory-safe byte-level protocol parsing |
| **JavaScript (Node)** | `modules/jscheck/jscheck.js` | source maps and secrets in public JS | the language of the files it reads |
| **NASM (x86-64)** | `modules/banner/banner.asm` | prints the banner (pure syscalls, ~600 bytes) | smallest possible startup path |
| **SQL** | `sql/schema.sql` | persistent results + summary queries | the data almost never changes |
| **Perl** | `modules/robots/robots_parser.pl` | robots.txt / sitemap.xml parsing | text munging is Perl's home turf |
| **Ruby** | `modules/cors/cors_check.rb` | CORS preflight/reflection analysis | concise HTTP + regex work |
| **PHP** | `modules/php/phpcheck.php` | exposed phpinfo/debug pages | reproduces what a PHP server would render |
| **PowerShell** | `modules/ps/checks.ps1` | independent header check via `pwsh` | second implementation to cross-check |

If a toolchain is **not installed**, that module is skipped with a warning —
the scan still completes. `python3 main.py --list-modules` shows exactly what
is ready on your machine.

## What it checks

| # | Check | Where |
|---|---|---|
| 1 | Missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) | python-core + `pwsh` + C++ cross-check |
| 2 | Exposed sensitive paths (`/.git/HEAD`, `/.env`, `/backup.zip`, `/phpinfo.php`, `/server-status`, `/config.bak`, `/.DS_Store`, 30+ more) | Go (`pathfinder`), PHP |
| 3 | Directory listing enabled | python-core (body signatures) |
| 4 | Insecure cookie flags (`Secure`, `HttpOnly`, `SameSite`) | python-core, `pwsh` |
| 5 | CORS wildcard / reflected origin with credentials | Ruby |
| 6 | TLS problems: expired or soon-expiring certificate, weak protocols (TLS 1.0/1.1), weak keys, self-signed | Rust |
| 7 | Verbose server banners that reveal versions | python-core, C++, `pwsh` |
| 8 | No HTTP → HTTPS redirect (or a temporary/non-HTTPS one) | python-core, C++ |
| 9 | Exposed JavaScript source maps (`.js.map`), inline maps, hard-coded secrets | Node.js |

Extras: port reachability (C), response-timing stability (C++), robots.txt and
sitemap disclosure (Perl), `security.txt` presence (Perl).

Every finding carries a **severity**, **evidence**, **remediation**, a **CWE**
and a **CVSS** estimate, so the report is directly actionable.

## Requirements

**Minimum (always works):** Kali Linux (or any Debian/Ubuntu), `python3`,
`gcc`, `g++`, `make`. No pip packages — the Python side uses only the
standard library.

**Full feature set:** `nasm`, `golang`, `rustc`/`cargo`, `nodejs` (≥ 18),
`perl` + `libio-socket-ssl-perl`, `ruby`, `php-cli`, `pwsh`, `sqlite3`,
`libssl-dev`.

`install.sh` installs all of it with apt on a fresh Kali, and skips whatever
your apt sources do not provide.

## Installation on Kali Linux (step by step)

### 1. Clone the repository

```bash
git clone https://github.com/mrdineshpathro/Web-Misconfig.git
cd Web-Misconfig
```

### 2. Review the installer (recommended, always a good habit)

```bash
less install.sh
```

### 3. Run the installer

```bash
sudo ./install.sh
```

The installer prints the banner, then:

1. checks that the OS is Kali/Debian,
2. installs the required packages (`python3`, `build-essential`, `curl`, …),
3. installs the optional toolchains (`nasm`, `golang-go`, `rustc`, `cargo`,
   `nodejs`, `perl` modules, `ruby`, `php-cli`, `sqlite3`, `libssl-dev`),
4. tries to install PowerShell 7 (optional; if your apt source has no
   `powershell` package it prints the Microsoft-repo commands and moves on),
5. compiles every module it can (`make all`),
6. creates the launcher `/usr/local/bin/webmisconfig` (plus the alias `wms`),
7. runs a self-check and lists the ready modules.

Prefer a minimal install (`python3` + C/C++ only)?

```bash
sudo ./install.sh --minimal
```

No network / already have the packages?

```bash
sudo ./install.sh --no-apt
```

Custom location (default is the repository directory):

```bash
sudo ./install.sh --prefix /opt/webmisconfig
```

### 4. Verify

```bash
webmisconfig --list-modules
```

```
  READY  tlscheck     [tls    ] TLS protocol/certificate checker (Rust)
  READY  pathfinder   [paths  ] Concurrent sensitive-path discovery (Go)
  READY  timing       [banner ] Response-timing analyser + header cross-check (C++)
  ...
```

`SKIP` is fine — those modules simply will not run.

### 5. First scan (against your own lab)

```bash
webmisconfig -u https://example.com
```

You will be asked to confirm authorisation, then see a progress bar and a
summary. Add `-o reports/report.html` to get a shareable report.

### Manual installation (no installer)

```bash
sudo apt update
sudo apt install -y python3 build-essential make nasm golang-go rustc cargo \
    nodejs perl libio-socket-ssl-perl ruby php-cli sqlite3 libssl-dev
make all
python3 main.py --list-modules
```

## Usage

### Interactive (asks for authorization)

```bash
python3 main.py -u https://example.com
```

```
  AUTHORIZATION CONFIRMATION
  ------------------------------------------------------------------
  Target     : https://example.com/
  Only scan systems you own or have WRITTEN permission to test.
  Unauthorized scanning is illegal in most jurisdictions.
  ------------------------------------------------------------------
  Type "yes" (and press Enter) to confirm authorization: yes
```

### Non-interactive (CI / scripts)

```bash
python3 main.py -u https://example.com --i-have-permission -o reports/report.html
```

### More examples

```bash
# JSON for a pipeline, 12 threads, 30 requests/second cap
python3 main.py -u https://example.com --i-have-permission \
  --threads 12 --rate-limit 30 -o reports/report.json

# Only TLS, CORS and JavaScript checks
python3 main.py -u https://example.com -o report.html --modules tls cors js

# Everything except the port scan (slow networks)
python3 main.py -u https://example.com --exclude ports

# Verbose: every request and every module's stderr
python3 main.py -u https://example.com --verbose

# Fail a CI job when anything high or critical is found (exit code 2)
python3 main.py -u https://example.com --i-have-permission --fail-on high --quiet

# Scan an internal lab target (private IPs are refused unless you opt in)
python3 main.py -u http://10.10.14.5:8080 --allow-private --i-have-permission

# Query the history
python3 main.py --show-stats
```

### Keyboard / signals

`Ctrl+C` stops the scan immediately, writes the partial report and exits with
code `130`. Nothing is left half-written in the database.

## CLI reference

| Option | Default | Meaning |
|---|---|---|
| `-u`, `--url` | — | target URL (`http://` or `https://`; bare hosts get `http://`) |
| `-o`, `--output` | stdout | report path; extension selects `.txt`, `.json` or `.html` |
| `--threads N` | `8` | worker threads for concurrent probes |
| `--timeout S` | `10` | per-request timeout in seconds |
| `--rate-limit N` | `20` | max HTTP requests per second (`0` = unlimited) |
| `--modules M ...` | all | modules or groups: `tls paths cors js php robots banner ports headers` |
| `--exclude M ...` | — | modules/groups to skip |
| `-v`, `--verbose` | off | print each request and module stderr |
| `-q`, `--quiet` | off | no progress bar, summary only |
| `--i-have-permission` | off | confirm authorization non-interactively |
| `--allow-private` | off | allow loopback/RFC1918 targets |
| `--no-db` | off | do not write `scan_results.db` |
| `--db PATH` | `scan_results.db` | database location |
| `--fail-on SEV` | `none` | exit `2` when a finding ≥ severity exists (`info`…`critical`) |
| `--list-modules` | — | show module status and exit |
| `--build` | — | run `make all` and exit |
| `--show-stats` | — | print the last 20 scans from the database |
| `--version` | — | print the version |

Exit codes: `0` success · `1` usage/target error · `2` `--fail-on` threshold hit
· `130` interrupted.

## Reports

```
reports/
├── report.txt     # console-style report, works everywhere
├── report.json    # machine readable (see docs/example-report.json)
└── report.html    # self-contained, dark "cyber" theme, logo embedded,
                   # severity filter buttons, print-friendly
```

A rendered example lives in [`docs/example-report.html`](docs/example-report.html)
(open it in a browser), with [`docs/example-report.json`](docs/example-report.json)
and [`docs/example-report.txt`](docs/example-report.txt) alongside.

The risk score is a saturating weighted sum (critical = 40, high = 20,
medium = 8, low = 3, info = 0), mapped to grades A–F, so one critical finding
outranks ten informational ones.

## Storing results in SQLite

Every scan is stored automatically in `scan_results.db` (disable with
`--no-db`). The schema is plain SQL, see [`sql/schema.sql`](sql/schema.sql).

```bash
# create it by hand if you want a fresh database
sqlite3 scan_results.db < sql/schema.sql

# the recent scans
sqlite3 -header -column scan_results.db \
  "SELECT id, target, grade, risk_score FROM v_scan_summary ORDER BY id DESC LIMIT 10;"

# which checks fire most often in your environment
sqlite3 -header -column scan_results.db \
  "SELECT check_id, severity, COUNT(*) hits FROM findings GROUP BY 1,2 ORDER BY hits DESC LIMIT 10;"

# a longer list of ready-made queries
sqlite3 -header -column scan_results.db < sql/summary_queries.sql
```

## Project layout

```text
Web-Misconfig/
├── main.py                    # Python orchestrator + CLI
├── wmscore/                   # Python package (stdlib only)
│   ├── banner.py              # banner text + colours
│   ├── checks.py              # headers, cookies, redirect, listing, banner
│   ├── db.py                  # SQLite persistence
│   ├── findings.py            # finding model, severity, risk score
│   ├── http_util.py           # http.client wrapper: rate limit, UA fallback
│   ├── logo.py                # SVG logo generation (used in HTML reports)
│   ├── report.py              # TEXT / JSON / HTML writers
│   ├── runner.py              # module discovery, subprocess, JSON parsing
│   └── target.py              # URL validation, scope, private-host guard
├── modules/
│   ├── portcheck/portcheck.c  # C   - ports + banners
│   ├── timing/timing.cpp      # C++ - timing + header cross-check
│   ├── pathfinder/pathfinder.go   # Go - sensitive paths
│   ├── tlscheck/tlscheck.rs   # Rust - TLS + certificate
│   ├── tlscheck/Cargo.toml
│   ├── jscheck/jscheck.js     # Node - source maps + secrets
│   ├── banner/banner.asm      # NASM - banner (banner.sh = fallback)
│   ├── robots/robots_parser.pl# Perl - robots.txt / sitemap.xml
│   ├── cors/cors_check.rb     # Ruby - CORS
│   ├── php/phpcheck.php       # PHP  - phpinfo / debug pages
│   └── ps/checks.ps1          # PowerShell - header cross-check
├── sql/schema.sql             # SQLite schema
├── sql/summary_queries.sql    # ready-to-run SQL
├── install.sh                 # Bash installer for Kali
├── Makefile                   # builds C, C++, Go, Rust, NASM
├── tests/
│   ├── test_scan.py           # 43 offline unit tests
│   ├── mock_server.py         # deliberately misconfigured local site
│   ├── check_modules.sh       # verifies the JSON contract of every module
│   └── _validate_json.py
├── logo/                      # SVG logos (square, 4K, transparent, icon)
├── docs/                      # disclaimer, module docs, example reports
└── .github/workflows/ci.yml   # CI: 4 Python versions + every module
```

## Module contract (write your own module)

Any executable that prints one JSON object on stdout can be added to
`wmscore/runner.py`:

```json
{
  "module": "mytool",
  "ok": true,
  "target": "https://example.com/",
  "data": { "anything": "you want in the report" },
  "findings": [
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
      "cvss": 5.3
    }
  ]
}
```

Rules the runner enforces for you: a non-zero exit code, garbage on stdout or
a timeout are **warnings**, never fatal; unknown `severity` values become
`info`; missing fields are filled in; findings are de-duplicated by
`id + url`. Details and per-module examples are in
[docs/MODULES.md](docs/MODULES.md).

## Testing

```bash
make test          # 43 offline unit tests (no internet, uses the mock site)
make check         # builds what it can, then verifies each module's JSON
make lint          # shellcheck, perl -c, node --check, ruby -c, php -l
```

The mock site is a deliberately broken local server:

```bash
python3 tests/mock_server.py --port 8080 --https-port 8443 &
python3 main.py -u http://127.0.0.1:8080 --allow-private --i-have-permission
```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `module 'tlscheck' skipped: toolchain 'rustc' not installed` | `sudo apt install rustc cargo` then `make rust` |
| `timing ... built without OpenSSL` | `sudo apt install libssl-dev && make cpp` for HTTPS timing (HTTP timing already works) |
| `module 'ps' skipped: runtime 'pwsh' not installed` | optional: follow the Microsoft-repo commands printed by `install.sh` |
| `pwsh` reads stdin oddly / hangs | always call it as `pwsh -NoProfile -NonInteractive -File modules/ps/checks.ps1` (the runner does) |
| `--allow-private` error on a lab box | intended guard: loopback/RFC1918 targets need that flag |
| Findings look cached | `Vary: Origin` / CDN caching can hide headers; re-run with `--rate-limit 0` or against the origin IP |
| `database is locked` | another scan is writing; SQLite serialises writers (WAL is on), retry |
| Progress bar prints garbage in a pipeline | it auto-disables when stdout is not a TTY; use `-q` to be sure |
| DNS failures behind a proxy | set `HTTPS_PROXY`/`NO_PROXY` in the environment of `main.py` |

## Legal disclaimer

This tool is provided for **authorized security testing and education** only.
By using it you confirm that you have permission to test the target. The author
(mrdineshpathro) accepts no liability for misuse or for any damage caused by
this software. Scanning without permission can be a criminal offence
(e.g. CFAA in the US, §202a StGB in Germany, IT Act 2000 §43/66 in India) and
a breach of most hosting providers' terms. Read
[docs/DISCLAIMER.md](docs/DISCLAIMER.md).

## Credits

Made by **mrdineshpathro**

* GitHub: <https://github.com/mrdineshpathro>
* Instagram: <https://www.instagram.com/mr_dineshpatro>
* Buy Me a Coffee: <https://buymeacoffee.com/mrdineshpathro>

MIT licensed — see [LICENSE](LICENSE). No Kali Linux logo or trademark is used
anywhere in this project.
