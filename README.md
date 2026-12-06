<div align="center">

<img src="logo/logo-4k.png" alt="Web Misconfiguration Scanner logo" width="260">

# 🛡️ WEB MISCONFIGURATION SCANNER

**A modular, multi-language web misconfiguration auditor for Kali Linux.**

Safe · Non-destructive · JSON-contract modules · Reports in TEXT / JSON / HTML

[![Version](https://img.shields.io/badge/version-1.0.0-00FF9C?style=for-the-badge&labelColor=0A1220)](https://github.com/mrdineshpathro/Web-Misconfig/releases)
[![License](https://img.shields.io/badge/license-MIT-00D4FF?style=for-the-badge&labelColor=0A1220)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Debian-00FF9C?style=for-the-badge&labelColor=0A1220)](#-installation-on-kali-linux)
[![Python](https://img.shields.io/badge/python-3.9%2B-00D4FF?style=for-the-badge&labelColor=0A1220)](#-requirements)
[![Tests](https://img.shields.io/badge/tests-43%20unit%20%2B%20CI%20matrix-00FF9C?style=for-the-badge&labelColor=0A1220)](#-testing)
[![Languages](https://img.shields.io/badge/languages-13-00D4FF?style=for-the-badge&labelColor=0A1220)](#-why-thirteen-languages)

[🚀 Quick start](#-quick-start-60-seconds) ·
[🔍 Checks](#-what-it-checks) ·
[📦 Install](#-installation-on-kali-linux) ·
[🎛️ CLI](#️-cli-reference) ·
[📊 Reports](#-reports) ·
[🗺️ Roadmap v2](#️-roadmap) ·
[🧪 Tests](#-testing) ·
[⚖️ Legal](#️-legal-disclaimer)

</div>

---

> [!WARNING]
> ### 🔐 Authorized testing only
> Use this tool **only** against systems you own or have **explicit written
> permission** to test. Unauthorized scanning is illegal in most jurisdictions.
> The scanner refuses to start until you confirm authorization — via the
> interactive `yes` prompt or the `--i-have-permission` flag.
> Full text: **[docs/DISCLAIMER.md](docs/DISCLAIMER.md)**.

---

## 🚀 Quick start (60 seconds)

```bash
# 1️⃣ clone
git clone https://github.com/mrdineshpathro/Web-Misconfig.git
cd Web-Misconfig

# 2️⃣ install (apt + build every module + create the `webmisconfig` launcher)
sudo ./install.sh

# 3️⃣ see what your machine can run
webmisconfig --list-modules

# 4️⃣ scan something you are allowed to scan
webmisconfig -u https://example.com

# 5️⃣ get a shareable report
webmisconfig -u https://example.com --i-have-permission -o reports/report.html
```

**No Kali box handy?** Try it against the bundled deliberately-broken site:

```bash
python3 tests/mock_server.py --port 8080 &        # 🧪 local "victim"
webmisconfig -u http://127.0.0.1:8080 --allow-private --i-have-permission
```

<details>
<summary>📸 <b>What the output looks like</b> (click to expand)</summary>

```text
==========================================
  WEB MISCONFIGURATION SCANNER
  Made by: mrdineshpathro
  GitHub:        https://github.com/mrdineshpathro
  Instagram:     https://www.instagram.com/mr_dineshpatro
  Buy Me a Coffee: buymeacoffee.com/mrdineshpathro
==========================================

[+] Authorized: confirmed via --i-have-permission by operator
[*] Target: https://demo.corp.example/ | threads=8 timeout=10.0s rate-limit=20.0/s
[*] Modules: tlscheck, pathfinder, timing, portcheck, jscheck, robots, cors, php, ps + python-core

[FINDING] [critical] AWS access key ID in client-side JavaScript
[FINDING] [high]     HTTP is served without redirecting to HTTPS
[FINDING] [medium]   Missing Content-Security-Policy header
[FINDING] [low]      Verbose server header reveals software version

  SUMMARY  target=https://demo.corp.example/
  findings=20  critical=1 high=1 medium=6 low=6 info=6
  risk score=88/100 (grade F)  duration=4.8s  requests=63
[+] report written: reports/report.html
```

</details>

---

## 🧠 Why thirteen languages?

Because each job belongs to the language that does it best — and **every**
module speaks the same JSON contract over `subprocess`. Missing a toolchain?
That module is skipped with a 🤝 friendly hint; the scan never dies.

| | Language | Module | Superpower |
|:--:|:--|:--|:--|
| 🐚 | **Bash** | `install.sh`, `banner.sh` | apt-first installs, builds, launcher |
| 🐍 | **Python 3** | `main.py`, `wmscore/` | CLI, orchestration, TEXT/JSON/HTML reports (stdlib only!) |
| 🇨 | **C** | `modules/portcheck` | non-blocking port sweep in a single `poll()` |
| 🇨➕➕ | **C++** | `modules/timing` | microsecond connect/TLS/TTFB timing |
| 🐹 | **Go** | `modules/pathfinder` | 45 paths in parallel, soft-404 fingerprinting |
| 🦀 | **Rust** | `modules/tlscheck` | hand-rolled ClientHello + DER certificate parser, zero crates |
| 🟢 | **Node.js** | `modules/jscheck` | source maps & secret hunting in public JS |
| ⚙️ | **NASM (x86-64)** | `modules/banner` | banner in ~9 KB, raw syscalls, no libc |
| 🗄️ | **SQL (SQLite)** | `sql/schema.sql` | persistent results + ready-made analytics |
| 🐪 | **Perl** | `modules/robots` | robots.txt / sitemap.xml / security.txt parsing |
| 💎 | **Ruby** | `modules/cors` | CORS preflight & origin-reflection analysis |
| 🐘 | **PHP** | `modules/php` | phpinfo / debug page detection |
| 🪟 | **PowerShell** | `modules/ps` | independent header check through `pwsh` |

---

## 🔍 What it checks

All checks are **passive**: status codes, headers, TLS handshakes and small
body signatures. No exploitation, no brute force, no uploads. 🛑

| | Check | Severity range | Modules |
|:--:|:--|:--|:--|
| 🧱 | **Missing security headers** — CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | info → medium | python-core + 🪟 pwsh + 🇨➕➕ C++ |
| 📂 | **Exposed sensitive paths** — `/.git/HEAD`, `/.env`, `/backup.zip`, `/phpinfo.php`, `/server-status`, `/config.bak`, `/.DS_Store` (+37 more) | low → critical | 🐹 Go, 🐘 PHP |
| 🗂️ | **Directory listing enabled** | medium | python-core |
| 🍪 | **Insecure cookie flags** — `Secure`, `HttpOnly`, `SameSite` | medium → high | python-core, 🪟 pwsh |
| 🌐 | **CORS misconfiguration** — wildcard, reflected origin, credentials, missing `Vary` | medium → critical | 💎 Ruby |
| 🔒 | **TLS problems** — expired/expiring cert, TLS 1.0/1.1, weak keys, SHA-1, self-signed | medium → high | 🦀 Rust |
| 🏷️ | **Verbose banners** leaking `Apache/2.4.49`, `PHP/7.4`, … | low | python-core + 🇨➕➕ + 🪟 |
| 🔁 | **No HTTP → HTTPS redirect** (or a temporary / non-HTTPS one) | low → high | python-core, 🇨➕➕ |
| 🗺️ | **Exposed JavaScript source maps** + hard-coded secrets (redacted) | info → critical | 🟢 Node.js |

**Bonus telemetry** 🎁 — open administrative ports (🇨), response-timing
stability (🇨➕➕), robots/sitemap disclosure + `security.txt` (🐪).

Every finding ships with **severity**, **evidence**, **remediation**, **CWE**
and a **CVSS** estimate → the report is directly actionable. ✅

---

## 📦 Requirements

<table>
<tr><td>✅ <b>Minimum (always works)</b></td><td>Kali / Debian / Ubuntu, <code>python3</code>, <code>gcc</code>, <code>g++</code>, <code>make</code> — <b>zero pip packages</b></td></tr>
<tr><td>✨ <b>Full feature set</b></td><td><code>nasm</code>, <code>golang-go</code>, <code>rustc</code>/<code>cargo</code>, <code>nodejs</code> ≥ 18, <code>perl</code> + <code>libio-socket-ssl-perl</code>, <code>ruby</code>, <code>php-cli</code>, <code>pwsh</code>, <code>sqlite3</code>, <code>libssl-dev</code></td></tr>
</table>

---

## 🧰 Installation on Kali Linux

### 1️⃣ Get the code

```bash
git clone https://github.com/mrdineshpathro/Web-Misconfig.git
cd Web-Misconfig
```

### 2️⃣ Run the installer

```bash
sudo ./install.sh
```

It will, in order:

| Step | What happens |
|:--:|:--|
| 1️⃣ | detect Kali/Debian (warns, never blocks, elsewhere) |
| 2️⃣ | `apt install` the **required** packages one by one |
| 3️⃣ | `apt install` the **optional** toolchains (skips what your sources lack) |
| 4️⃣ | try PowerShell 7 (prints the Microsoft-repo commands if unavailable) |
| 5️⃣ | `make all` — compile C, C++, Go, Rust, NASM |
| 6️⃣ | create `/usr/local/bin/webmisconfig` (+ alias `wms`) |
| 7️⃣ | run a self-check and print the module table |

### 🎛️ Installer options

```bash
sudo ./install.sh --minimal       # 🪶 python + C/C++ only (~40 MB)
sudo ./install.sh --no-apt        # 📴 offline / packages already present
sudo ./install.sh --no-launcher   # 🚫 skip the /usr/local/bin launcher
sudo ./install.sh --prefix /opt   # 📁 custom install directory
./install.sh --help               # ❓ help
```

### 3️⃣ Verify

```bash
webmisconfig --list-modules
```

```text
  READY  tlscheck     [tls    ] TLS protocol/certificate checker (Rust)
  READY  pathfinder   [paths  ] Concurrent sensitive-path discovery (Go)
  READY  timing       [banner ] Response-timing analyser + header cross-check (C++)
  READY  portcheck    [ports  ] Open port / banner grabber (C, prebuilt binary)
  READY  jscheck      [js     ] Source-map & secret detection in public JS (Node.js)
  READY  robots       [robots ] robots.txt / sitemap.xml parser (Perl)
  SKIP   cors         [cors   ] CORS misconfiguration checker (Ruby)
         runtime 'ruby' not installed  (apt install ruby)
```

`SKIP` is fine — it even tells you the exact `apt install` command. 🧙

### 🔧 Manual install (no installer)

```bash
sudo apt update
sudo apt install -y python3 build-essential make nasm golang-go rustc cargo \
    nodejs perl libio-socket-ssl-perl ruby php-cli sqlite3 libssl-dev
make all
python3 main.py --list-modules
```

---

## 🕹️ Usage

### 🗣️ Interactive (asks for authorization)

```bash
python3 main.py -u https://example.com
```

```text
  AUTHORIZATION CONFIRMATION
  ------------------------------------------------------------------
  Target     : https://example.com/
  Only scan systems you own or have WRITTEN permission to test.
  Unauthorized scanning is illegal in most jurisdictions.
  ------------------------------------------------------------------
  Type "yes" (and press Enter) to confirm authorization: yes
```

### 🤖 Non-interactive (CI / scripts)

```bash
python3 main.py -u https://example.com --i-have-permission -o reports/report.html
```

### 🍳 Recipes

```bash
# 📄 HTML report, 12 threads, 30 req/s
python3 main.py -u https://example.com --i-have-permission \
  --threads 12 --rate-limit 30 -o reports/report.html

# 🎯 Only TLS, CORS and JavaScript
python3 main.py -u https://example.com -o report.html --modules tls cors js

# 🕊️ Gentle on production: 2 req/s, skip the port sweep
python3 main.py -u https://example.com --rate-limit 2 --exclude ports

# 🔬 Maximum visibility
python3 main.py -u https://example.com --verbose

# 🚦 CI gate: exit 2 when anything ≥ high exists
python3 main.py -u https://example.com --i-have-permission --fail-on high --quiet

# 🏠 Internal lab target (private IPs need an explicit opt-in)
python3 main.py -u http://10.10.14.5:8080 --allow-private --i-have-permission

# 📈 Scan history
python3 main.py --show-stats
```

> [!TIP]
> 🛑 **Ctrl+C** stops cleanly: the partial report is still written and the exit
> code is `130`. Nothing is left half-written in the database.

---

## 🎛️ CLI reference

| Option | Default | Meaning |
|:--|:--:|:--|
| `-u`, `--url` | — | 🎯 target URL (bare hosts get `http://`) |
| `-o`, `--output` | stdout | 📄 report path; extension picks `.txt`, `.json`, `.html` |
| `--threads N` | `8` | 🧵 concurrent probe threads |
| `--timeout S` | `10` | ⏱️ per-request timeout (seconds) |
| `--rate-limit N` | `20` | 🚦 max requests/second (`0` = unlimited) |
| `--modules M …` | all | 🧩 modules or groups: `tls paths cors js php robots banner ports headers` |
| `--exclude M …` | — | 🚫 modules/groups to skip |
| `-v`, `--verbose` | off | 🔍 print each request + module stderr |
| `-q`, `--quiet` | off | 🤫 summary only, no progress bar |
| `--i-have-permission` | off | ✍️ confirm authorization non-interactively |
| `--allow-private` | off | 🏠 allow loopback / RFC1918 targets |
| `--no-db` | off | 🗄️ don't write `scan_results.db` |
| `--db PATH` | `scan_results.db` | 💾 database location |
| `--fail-on SEV` | `none` | 🚦 exit `2` when a finding ≥ severity exists |
| `--list-modules` | — | 🧭 module status table |
| `--build` | — | 🔨 `make all` and exit |
| `--show-stats` | — | 📊 last 20 scans from the database |
| `--version` | — | 🏷️ print version |

**Exit codes:** `0` ✅ success · `1` ❌ usage/target error · `2` 🚦 threshold hit · `130` 🛑 interrupted.

---

## 📊 Reports

<table>
<tr>
<td width="33%">

### 📝 TEXT
Console-style, plain ASCII.
Perfect for tickets, e-mail
and terminals without colour.

</td>
<td width="33%">

### 🧾 JSON
Machine-readable, stable
schema. Feeds dashboards,
SIEMs and CI pipelines.

</td>
<td width="33%">

### 🌈 HTML
Self-contained, dark cyber
theme, logo embedded,
severity filter buttons,
print-to-PDF friendly.

</td>
</tr>
</table>

```bash
python3 main.py -u https://example.com -o reports/report.txt    # 📝
python3 main.py -u https://example.com -o reports/report.json   # 🧾
python3 main.py -u https://example.com -o reports/report.html   # 🌈
```

📸 **See a real one:** open **[docs/example-report.html](docs/example-report.html)**
in your browser (also available as [JSON](docs/example-report.json) and
[TXT](docs/example-report.txt)).

**Risk score** — a saturating weighted sum (critical `40`, high `20`,
medium `8`, low `3`, info `0`) mapped to grades **A–F**, so one critical
finding outranks ten informational ones. 🎯

---

## 🗄️ Results in SQLite

Every scan lands in `scan_results.db` automatically (`--no-db` disables it).
Schema: [`sql/schema.sql`](sql/schema.sql).

```bash
# 🏗️ create it by hand
sqlite3 scan_results.db < sql/schema.sql

# 📊 the recent scans
sqlite3 -header -column scan_results.db \
  "SELECT id, target, grade, risk_score FROM v_scan_summary ORDER BY id DESC LIMIT 10;"

# 🔥 which checks fire most often in your environment
sqlite3 -header -column scan_results.db \
  "SELECT check_id, severity, COUNT(*) hits FROM findings GROUP BY 1,2 ORDER BY hits DESC;"

# 📚 all ready-made queries
sqlite3 -header -column scan_results.db < sql/summary_queries.sql
```

---

## 🧩 Architecture

```text
                        ┌────────────────────────────┐
        user ──────────▶│  main.py  (Python 3 CLI)   │
                        │  auth gate · scope · CLI   │
                        └─────────────┬──────────────┘
                                      │
                 ┌────────────────────┼─────────────────────┐
                 ▼                    ▼                     ▼
        ┌────────────────┐   ┌─────────────────┐   ┌──────────────────┐
        │ python-core    │   │ runner.py       │   │ report.py        │
        │ headers        │   │ subprocess +    │   │ TEXT / JSON/HTML │
        │ cookies        │   │ JSON contract   │   │ + logo (SVG)     │
        │ redirect       │   └────────┬────────┘   └────────┬─────────┘
        │ dir listing    │            │                     │
        └────────────────┘            ▼                     ▼
                             ┌──────────────────┐   ┌──────────────────┐
                             │ 13 modules       │   │ scan_results.db  │
                             │ C · C++ · Go     │   │ SQLite (WAL)     │
                             │ Rust · Node      │   └──────────────────┘
                             │ NASM · Perl      │
                             │ Ruby · PHP · PS  │
                             └──────────────────┘
```

```text
Web-Misconfig/
├── 🐍 main.py                 # orchestrator + CLI
├── 🧠 wmscore/                # python package (stdlib only)
│   ├── banner.py  checks.py  db.py  findings.py
│   ├── http_util.py  logo.py  report.py  runner.py  target.py
├── 🧩 modules/
│   ├── 🇨 portcheck/portcheck.c        🇨➕➕ timing/timing.cpp
│   ├── 🐹 pathfinder/pathfinder.go     🦀 tlscheck/tlscheck.rs
│   ├── 🟢 jscheck/jscheck.js           ⚙️ banner/banner.asm (+ banner.sh)
│   ├── 🐪 robots/robots_parser.pl      💎 cors/cors_check.rb
│   ├── 🐘 php/phpcheck.php             🪟 ps/checks.ps1
├── 🗄️ sql/schema.sql · summary_queries.sql
├── 🐚 install.sh        🔨 Makefile
├── 🧪 tests/            # 43 unit tests + mock server + JSON contract checker
├── 🎨 logo/             # SVG + 4K PNG branding
├── 📚 docs/             # DISCLAIMER · MODULES · RUNNING · example reports
└── 🤖 .github/workflows/ci.yml
```

---

## 🧪 Testing

```bash
make test     # 🧪 43 offline unit tests (spins up the mock site)
make check    # ✅ builds what it can, then validates every module's JSON
make lint     # 🧹 shellcheck · perl -c · node --check · ruby -c · php -l
```

The mock server is a *deliberately* broken site — exposed `.git`, `.env`,
`backup.zip`, wildcard CORS, insecure cookies, a source map and a fake AWS key:

```bash
python3 tests/mock_server.py --port 8080 --https-port 8443 &
python3 main.py -u http://127.0.0.1:8080 --allow-private --i-have-permission
```

🤖 **CI** runs on every push: Python 3.9 → 3.12 (unit tests, a full end-to-end
scan and the TEXT/JSON/HTML + SQLite artefacts), one build job per compiled
language (C, C++, Go, Rust, NASM), one contract job per script language
(Node, Perl, Ruby, PHP, PowerShell) and a lint job. Failures are published as
`::error::` annotations, so the reason is visible right on the PR.

---

## 🗺️ Roadmap

v1.0.0 is the foundation. **v2.0** is planned as **60 new features** across eight
themes — determinism & confidence scoring, evidence bundles with replay, sixteen
new misconfiguration checks, fleet-scale orchestration, richer reports, a plugin
API, and a quality bar enforced in CI.

| | Theme | Highlights | Effort |
|:--:|:--|:--|--:|
| 🎯 | **Accuracy & determinism** | deterministic output, JSON Schema, **confidence scoring**, soft-404 v2, baseline & suppression files | 24.5 d |
| 🔍 | **Evidence & verification** | per-finding evidence bundles, `wms replay`, `curl` export, SARIF | 31 d |
| 🛑 | **New checks** | COOP/COEP/CORP, cache-control, method matrix, cookie scope & entropy, redirect hygiene, HTTP/2+3 | 62.5 d |
| ⚡ | **Fleet scale** | `wms.yml` profiles, multi-target engine, **hard scope guard**, resume, distributed workers | 41.5 d |
| 🎛️ | **UX & reports** | CSV/Markdown/SARIF, HTML report v2, remediation playbooks, report diff, aliases | 46.5 d |
| 🧩 | **Ecosystem** | plugin API, MCP server, notifiers, Docker image, GitHub Action, rule catalogue | 28 d |
| 🧪 | **Quality** | golden-file suite, fuzzing, performance budgets | 18 d |

📘 **Full plan:** **[docs/ROADMAP-v2.md](docs/ROADMAP-v2.md)** — all 60 features with
effort estimates, safety tiers, architecture changes, release cut lines and the
open decisions.

> [!IMPORTANT]
> v2 splits checks into **safety tiers**: 🟢 Tier A (passive, always on),
> 🟡 Tier B (active probes, `--active` only) and 🔴 Tier C (third-party lookups,
> requires a signed scope file). v1's entire feature set stays Tier A.

---

## 🧩 Write your own module (JSON contract)

Any executable that prints **one JSON object** on stdout is a valid module:

```json
{
  "module": "mytool",
  "ok": true,
  "target": "https://example.com/",
  "data":   { "anything": "shown in the report" },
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

The runner protects you: non-zero exit, garbage stdout or a timeout become
**warnings**, never fatal; unknown severities collapse to `info`; findings are
de-duplicated by `id + url`. 📘 Details: **[docs/MODULES.md](docs/MODULES.md)**.

---

## 🩺 Troubleshooting

| 😵 Symptom | 🔧 Fix |
|:--|:--|
| `module 'tlscheck' skipped: rustc not installed` | `sudo apt install rustc cargo && make rust` |
| `timing … built without OpenSSL` | `sudo apt install libssl-dev && make cpp` (HTTP timing already works) |
| `module 'ps' skipped: pwsh not installed` | optional — follow the Microsoft-repo commands from `install.sh` |
| `pwsh` hangs on stdin | always call it as `pwsh -NoProfile -NonInteractive -File …` (the runner does) |
| `--allow-private` error on a lab box | that's the guard — add the flag for loopback/RFC1918 |
| Findings look cached | CDN caching can hide headers; retry with `--rate-limit 0` against the origin |
| `database is locked` | another scan is writing; SQLite serialises writers (WAL enabled) |
| Progress bar garbage in a pipeline | it auto-disables off-TTY; use `-q` to be sure |
| DNS failures behind a proxy | export `HTTPS_PROXY` / `NO_PROXY` for `main.py` |

📖 Step-by-step terminal walkthrough: **[docs/RUNNING.md](docs/RUNNING.md)**.

---

## ⚖️ Legal disclaimer

> [!CAUTION]
> This tool is for **authorized security testing and education only**. By using
> it you confirm that you have permission to test the target. The author
> (**mrdineshpathro**) accepts no liability for misuse or damage. Scanning
> without permission can be a criminal offence — e.g. CFAA (US), §202a StGB
> (DE), Computer Misuse Act (UK), IT Act 2000 §43/66 (IN) — and a breach of
> most hosting terms. Read **[docs/DISCLAIMER.md](docs/DISCLAIMER.md)**.

---

## 💚 Support & credits

<div align="center">

**Made with ❤️ by mrdineshpathro**

[![GitHub](https://img.shields.io/badge/GitHub-mrdineshpathro-0A1220?style=for-the-badge&logo=github&logoColor=00FF9C)](https://github.com/mrdineshpathro)
[![Instagram](https://img.shields.io/badge/Instagram-mr__dineshpatro-0A1220?style=for-the-badge&logo=instagram&logoColor=00D4FF)](https://www.instagram.com/mr_dineshpatro)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-mrdineshpathro-0A1220?style=for-the-badge&logo=buymeacoffee&logoColor=00FF9C)](https://buymeacoffee.com/mrdineshpathro)

⭐ **If this saved you time, drop a star — it genuinely helps!**
🐛 Found a bug? [Open an issue](https://github.com/mrdineshpathro/Web-Misconfig/issues)
🤝 Want to add a module? See [docs/MODULES.md](docs/MODULES.md)

<sub>MIT licensed · no Kali Linux logo or trademark is used anywhere in this project</sub>

</div>
