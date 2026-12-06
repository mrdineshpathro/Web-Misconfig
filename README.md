<div align="center">

<img src="logo/logo-4k.png" alt="Web Misconfiguration Scanner logo" width="260">

# 🛡️ WEB MISCONFIGURATION SCANNER

**A modular, multi-language web misconfiguration auditor for Kali Linux.**

Safe · Non-destructive · JSON-contract modules · **85 checks** · **6 report formats** · **three safety tiers** · **Kali cross-checks**

[![Version](https://img.shields.io/badge/version-2.0.0-00FF9C?style=for-the-badge&labelColor=0A1220)](https://github.com/mrdineshpathro/Web-Misconfig/releases)
[![License](https://img.shields.io/badge/license-MIT-00D4FF?style=for-the-badge&labelColor=0A1220)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Debian-00FF9C?style=for-the-badge&labelColor=0A1220)](#-installation-on-kali-linux)
[![Python](https://img.shields.io/badge/python-3.9%2B-00D4FF?style=for-the-badge&labelColor=0A1220)](#-requirements)
[![Tests](https://img.shields.io/badge/tests-202%20unit%20%2B%20CI%20matrix-00FF9C?style=for-the-badge&labelColor=0A1220)](#-testing)
[![Languages](https://img.shields.io/badge/languages-13-00D4FF?style=for-the-badge&labelColor=0A1220)]
[![Checks](https://img.shields.io/badge/checks-85-00FF9C?style=for-the-badge&labelColor=0A1220)](rules/catalogue.json)
[![Kali](https://img.shields.io/badge/kali-nmap%20%C2%B7%20sslscan%20%C2%B7%20openssl-00D4FF?style=for-the-badge&labelColor=0A1220)](#-kali-linux-cross-checks)
[![Formats](https://img.shields.io/badge/formats-TEXT%20%C2%B7%20JSON%20%C2%B7%20HTML%20%C2%B7%20CSV%20%C2%B7%20MD%20%C2%B7%20SARIF-00D4FF?style=for-the-badge&labelColor=0A1220)](#-reports)

[🚀 Quick start](#-quick-start-60-seconds) ·
[✨ What's new in v2](#-whats-new-in-v2) ·
[🔍 Checks](#-what-it-checks) ·
[📦 Install](#-installation-on-kali-linux) ·
[🎛️ CLI](#-cli-reference) ·
[📊 Reports](#-reports) ·
[🧠 Confidence](#-confidence-why-you-can-trust-a-finding) ·
[🎚️ Tiers](#-safety-tiers) ·
[🔧 Kali](#-kali-linux-cross-checks) ·
[🗺️ Roadmap](#-roadmap) ·
[🧪 Tests](#-testing) ·
[⚖️ Legal](#-legal-disclaimer)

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

# 6️⃣ cross-check your findings with Kali's read-only tools (optional)
sudo ./install.sh --with-kali
webmisconfig -u https://example.com --i-have-permission --kali

# 7️⃣ v2: only what changed since last week, with evidence you can replay
webmisconfig -u https://example.com --i-have-permission \
  --baseline reports/last.json --suppress .wms-suppress.yml \
  --evidence evidence/ -o reports/today.sarif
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

[*] Scope: 1 entr(y/ies) - https://demo.corp.example/
[+] Authorized: confirmed via --i-have-permission by operator
[*] Target: https://demo.corp.example/ | threads=8 timeout=10.0s rate-limit=20.0/s
[*] Modules: tlscheck, pathfinder, timing, portcheck, jscheck, robots, cors, php, ps + python-core
[!] edge/proxy detected (cloudflare): header findings downgraded to tentative

[FINDING] [critical/certain]  Secret detected in client-side JavaScript
[FINDING] [high/firm]         Cookie 'session' is set without the Secure flag
[FINDING] [medium/tentative]  Missing Content-Security-Policy header
[FINDING] [low/certain]       Verbose server header reveals software version

  SUMMARY  target=https://demo.corp.example/
  findings=21  critical=1 high=3 medium=6 low=10 info=2
  risk score=81/100 (grade F)  duration=4.8s  requests=63
  confidence: 7 certain / 11 firm / 3 tentative  suppressed=1
[+] 19 evidence bundle(s) -> evidence/ (+ index.json, replay with curl)
[+] report written: reports/today.sarif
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

## ✨ What's new in v2

v1 answered *"is this header missing?"*. v2 answers the questions that decide
whether a report is worth reading. 🚀

<table>
<tr>
<td width="50%" valign="top">

### 🧠 It tells you *how sure* it is
Every finding now carries a confidence level —
**`certain`** · **`firm`** · **`tentative`** — plus a one-line
explanation of *why*. Absence-claims behind a CDN are downgraded
automatically; findings two modules agree on are upgraded.
Risk scoring is confidence-weighted, so a maybe is not worth a must.

```bash
python3 main.py -u https://example.com --explain
```

</td>
<td width="50%" valign="top">

### 🎯 It only reports what is new
Point it at last week's JSON and the report becomes a **change
report**: `new`, `known`, `fixed`, `regressed`. Perfect for a weekly
cron job that should stay silent until something actually changes.

```bash
python3 main.py -u https://example.com \
  --baseline reports/last-week.json
```

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🙈 Suppressions that expire
Hide accepted risk **with a reason, a ticket and an expiry date** — or
not at all. Expired rules stop matching and are listed as warnings;
suppressed findings stay in the report marked `suppressed` so nobody
can quietly bury them.

```yaml
# .wms-suppress.yml
version: 1
rules:
  - id: HDR-PERMISSIONS
    url: "https://legacy.example.com/*"
    reason: "Owned by another team, risk accepted"
    ticket: SEC-4412
    expires: 2026-06-01
```

</td>
<td width="50%" valign="top">

### 📦 Evidence you can replay
`--evidence DIR` writes one JSON bundle per finding containing the
request, the response headers, a body excerpt with a SHA-256, the exact
assertion and a ready-to-run `curl`. Months later you can prove what
the scanner saw — and re-prove it.

```bash
python3 main.py -u https://example.com --evidence evidence/
jq -r .replay evidence/HDR-CSP-*.json | bash
```

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🗂️ One file describes the whole engagement
Modules, limits, per-target overrides and output naming in a single
`wms.yml`. No more 12-flag command lines remembered from a chat.

```yaml
version: 1
name: acme-quarterly
defaults:
  modules: [tls, headers, cors, js, paths]
  rate_limit: 15
  output: reports/{host}-{date}.html
targets:
  - https://www.example.com
  - https://api.example.com
    rate_limit: 5
```

</td>
<td width="50%" valign="top">

### 🔒 A scope allow-list, enforced
Every URL — including redirect hops — is checked against an explicit
list. Out-of-scope requests are **refused and reported**, never
silently followed. `--authz-file` turns the written authorization into
a machine-checked gate with an expiry date.

```bash
python3 main.py -u https://app.example.com \
  --authz-file authorization.txt \
  --scope https://api.example.com/v2/
```

</td>
</tr>
</table>

### 🔧 Kali cross-checks (`--kali`)

Fourth-engine problem: *"how do you know?"* With `--kali`, Kali's read-only
tools re-prove what we found. `nmap` corroborates ports and service banners,
`sslscan`/`openssl` corroborate TLS, and **disagreements are printed, not
resolved in our favour**.

```bash
sudo ./install.sh --with-kali          # nmap, sslscan, whatweb (opt-in)
python3 main.py -u https://target --i-have-permission --kali
python3 main.py --list-kali            # registry: what runs, what is refused, why
```

Frozen argv per profile (`-T3`, TCP only, no NSE), `shell=False` enforced by
test, scope checked before every tool, 8 MiB pipe cap, raw XML kept as
evidence. `sqlmap`, `nikto`, `gobuster`, `hydra` are refused **by policy** —
they are in the registry only so the refusal is explicit.

📘 **[docs/KALI.md](docs/KALI.md)** · **[docs/KALI-INTEGRATION-PLAN.md](docs/KALI-INTEGRATION-PLAN.md)**

### 📤 Six report formats, one source of truth

| Format | Extension | Best for |
|:--|:--|:--|
| 📝 **TEXT** | `.txt` | tickets, email, terminals |
| 🧾 **JSON** | `.json` | automation (`schemas/report-v2.json`) |
| 🌈 **HTML** | `.html` | sharing with stakeholders — self-contained, no CDN |
| 📊 **CSV** | `.csv` | spreadsheets, triage meetings |
| 📑 **Markdown** | `.md` | PR comments, wikis, Notion |
| 🛡️ **SARIF 2.1.0** | `.sarif` | GitHub code scanning, DefectDojo, Azure DevOps |

```bash
python3 main.py -u https://example.com -o report.sarif        # GitHub code scanning
python3 main.py -u https://example.com --format markdown      # stdout, pipe anywhere
python3 main.py --diff old.json new.json --format markdown    # what changed
python3 main.py --list-checks                                 # all 79 checks
```

### 🧰 New checks (v1 → v2)

| Theme | New checks |
|:--|:--|
| 🧱 **Modern headers** | `COOP` · `COEP` · `CORP` |
| 🛡️ **CSP quality** | `unsafe-inline` · `unsafe-eval` · wildcard · `data:` · missing `frame-ancestors` · no reporting endpoint · unrestricted `object-src` |
| 🗃️ **Cache control** | missing `Cache-Control` on session pages · `public` on authenticated responses · missing `Vary: Accept-Encoding` / `Vary: Origin` |
| 🧾 **Content type** | no `Content-Type` · HTML without charset · type/body mismatch · JS served as `text/plain` |
| 🍪 **Cookie hygiene** | parent-domain cookies · `__Host-`/`__Secure-` prefix misuse · `SameSite=None` without `Secure` · low-entropy session ids |
| 🔀 **Redirects** | HTTPS → HTTP downgrade · redirect into RFC1918/loopback (SSRF smell) · loops · off-host hops |
| 🌐 **Page metadata** | third-party scripts without SRI · mixed content · `target=_blank` without `noopener` · deprecated `X-XSS-Protection` · policy via `<meta>` · third-party inventory |
| 💥 **Error pages** | Python/PHP/Java/JS stack traces · database errors · default server pages |
| 🕵️ **Tier B (opt-in)** | method matrix (`PUT`/`DELETE`/`PATCH`/`TRACE` — advertised *and* actually answered) · robots.txt paths that really exist |

Plus a machine-readable catalogue of every check — id, severity, tier and the
module that emits it:

```bash
python3 main.py --list-checks | head
#  TIER SEVERITY CATEGORY     ID                               MODULE
#  A    low      banner       BANNER-SERVER                    python-core
#  A    low      cache        CACHE-NO-CONTROL                 python-core
```

> 📖 Full inventory: **[rules/catalogue.json](rules/catalogue.json)** ·
> design notes and the remaining roadmap: **[docs/ROADMAP-v2.md](docs/ROADMAP-v2.md)**

---

## 🔍 What it checks

All **tier A** checks are **passive**: status codes, headers, TLS handshakes and
small body signatures — no exploitation, no brute force, no uploads. The seven
**tier B** checks add one opt-in request each (`--active`) and still send no
request body. 🛑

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

**Kali cross-checks** 🔧 (`--kali`, opt-in) — nmap re-proves ports and service
banners, sslscan/openssl re-prove TLS, and disagreements between our engine and
theirs are printed in the report instead of being resolved in our favour. Six
`KALI-*` ids; the offensive tools are refused by policy.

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

### ✨ v2 flags

| Option | Meaning |
|:--|:--|
| `--active` | 🎚️ enable **tier B** checks (method matrix, robots-reality) — still non-destructive |
| `--authz-file FILE` | ✍️ signed authorization record: engagement, authoriser, expiry, scope |
| `--scope URL …` | 🔒 extra in-scope URLs/prefixes; everything else is refused |
| `--suppress [FILE]` | 🙈 suppression rules (default `.wms-suppress.yml`); `--no-suppress` ignores them |
| `--baseline FILE` | 🎯 previous report JSON → only new/regressed findings are surfaced |
| `--evidence DIR` | 📦 write a replayable bundle per finding + `index.json` |
| `--profile FILE` | 🗂️ `wms.yml`: modules, limits, targets and output pattern |
| `--targets-file FILE` | 📋 one target per line, sequential batch mode |
| `--format FMT` | 📤 `text` · `json` · `html` · `csv` · `markdown` · `sarif` |
| `--explain` | 🧠 print *why* each finding has its confidence level |
| `--diff OLD NEW` | 🔀 compare two reports (exit `2` on regressions) |
| `--list-checks` | 📖 print the catalogue (id, severity, tier, module) |
| `--init {suppress,profile,authz}` | 🪄 write a documented starter file |
| `--progress MODE` | 📶 `auto` · `plain` (log-friendly) · `none` |

### 🔧 Kali flags

| Option | Meaning |
|:--|:--|
| `--kali` | cross-check with installed read-only tools (class 1) |
| `--kali-profile P` | `quick` · `standard` (default) · `deep` — frozen argv, not flags |
| `--kali-tools T …` | restrict to specific tools, e.g. `nmap sslscan` |
| `--kali-timeout S` | per-tool timeout (default `180`) |
| `--kali-discover` | tier B: `nmap -sn` + `whatweb`; writes **proposals** to `kali-discovered.txt` |
| `--kali-max-hosts N` | discovery cap (default `32`) |
| `--no-kali` | kill switch, overrides a profile setting |
| `--list-kali` | print the registry: class, tier, install state, exact argv, refusals |

**Exit codes:** `0` ✅ success · `1` ❌ usage/target error · `2` 🚦 threshold hit · `130` 🛑 interrupted.

---

## 🔧 Kali Linux cross-checks

v2 made every finding state its **confidence**. Kali integration attacks the
next question: *"how do you know?"* — by re-proving findings with a second,
independent engine and by printing what it disagrees with.

> [!NOTE]
> **Cross-check, not scanner-merge.** Nothing here turns this into a
> vulnerability scanner. No payloads, no brute force, no exploitation, and the
> offensive tools are refused by policy even if you ask for them.

<table>
<tr>
<td width="50%" valign="top">

### 🟢 Class 1 — corroborators (always safe)
`nmap` · `sslscan` · `openssl` · `testssl.sh`

Read-only, single target, frozen argv. They upgrade our findings to `certain`
and attach the raw XML as evidence.

</td>
<td width="50%" valign="top">

### 🔵 Class 2 — discovery (opt-in)
`nmap -sn` · `whatweb`

Enumeration only, capped at 32 hosts. Discovered hosts are written to
`kali-discovered.txt` as **proposals** — nothing is scanned until you approve it.

</td>
</tr>
</table>

```text
$ python3 main.py -u https://demo.corp.example --i-have-permission --kali
[+] kali[standard]: ran openssl, sslscan, nmap · 4 corroborated · 2 new · 1 disagreement(s)
[!] kali disagreement: nmap found ports our sweep did not: [3306]
...
  Corroboration   : strong
  DISAGREEMENTS (our engine vs Kali tooling - both answers shown)
  --------------------------------------------------------------------------
    topic      : ports
    our view   : [443]
    tool view  : [22, 443, 3306]
    detail     : nmap found ports our sweep did not: [3306]
```

**What ships in the report**

| Field | Meaning |
|:--|:--|
| `kali.tools_run` / `kali.tools[]` | what ran, with the exact argv, duration, bytes and raw file |
| `kali.corroborated` | findings upgraded to `certain` by a second engine |
| `kali.created` | new `KALI-*` findings from a fixed mapping table |
| `kali.disagreements` | where the two engines disagree — shown, never resolved silently |
| `kali.skipped` | every tool that did **not** run, and why (`apt install …`) |
| `corroboration` | `none` · `partial` · `strong` — printed in the report disclaimer |

**Safety, enforced by tests (not prose)**

* frozen argv per profile — no `-T4/-T5`, no UDP, no `--script`, ever;
* `shell=False` everywhere; a test greps the package and fails the build;
* scope guard consulted before any tool starts;
* hard timeout, 8 MiB pipe cap (a flooding tool is killed, not buffered),
  scrubbed environment, URL credentials stripped;
* `sqlmap`/`hydra`/`metasploit`/`wpscan`/`responder` are **refused** — their
  entries exist only so the refusal is auditable.

📘 **[docs/KALI.md](docs/KALI.md)** for the full guide (profiles, manual
verifier recipes, troubleshooting, how to add a tool) ·
**[docs/KALI-INTEGRATION-PLAN.md](docs/KALI-INTEGRATION-PLAN.md)** for the design.

---

## 🧠 Confidence — why you can trust a finding

A scanner that cannot say *how sure it is* makes you re-verify everything by
hand. v2 assigns every finding one of three levels and prints the reason with
`--explain`:

<table>
<tr>
<td width="33%" valign="top">

### 🟢 `certain`
The proof is in the bytes we captured: a `Set-Cookie` without `Secure`, a
`Traceback` in the error page, a `phpinfo()` table. Or two independent modules
agree on the same check.

</td>
<td width="33%" valign="top">

### 🔵 `firm`
A real observation, but one class of doubt remains: a single sample, or an
*absence* claim that a CDN/reverse proxy could be responsible for.

</td>
<td width="33%" valign="top">

### 🟡 `tentative`
Inherently indirect: timing-based findings, soft-404 ambiguity, or **any
header finding behind a detected edge** (Cloudflare, Akamai, Fastly,
CloudFront, Incapsula, Envoy…), where the edge may add or strip headers.

</td>
</tr>
</table>

Confidence feeds the score: a tentative critical weighs **0.4×**, a firm one
**0.75×**, a certain one **1.0×**. A "maybe" never outranks a "must". ✅

```text
  confidence: 7 certain / 11 firm / 0 tentative
  confidence: 9 certain / 6 firm / 3 tentative   ← edge detected, headers hedged
```

---

## 🎚️ Safety tiers

Powerful checks are useless if nobody can run them safely, so every check
declares its tier — and the tool enforces it.

| Tier | Gate | What it does |
|:--:|:--|:--|
| 🟢 **A** | always on | GET/HEAD only, status + headers + small body signatures. 72 checks. |
| 🟡 **B** | `--active` | One extra request per target: `OPTIONS` method matrix (no bodies, no auth) and existence checks for robots.txt paths. 7 checks. |
| 🔴 **C** | `--authz-file` | Reserved for future intrusive checks. Nothing in v2 ships in tier C — nothing to disable. |

Scope is enforced independently of tier: a redirect to another host, a
discovered subdomain or a `Location:` header pointing at `127.0.0.1` is
checked **before** the request goes out, refused if out of scope, and recorded
in `scope.refused_requests`. 🔒

---

## 🔁 The three workflows that matter

<table>
<tr>
<td width="33%" valign="top">

### 🗓️ Nightly drift
```bash
python3 main.py -u $URL \
  --baseline reports/last.json \
  --suppress .wms-suppress.yml \
  -o reports/today.json --format json
```
Exit `2` only when something **new** appears.

</td>
<td width="33%" valign="top">

### 🧪 Pull-request gate
```bash
python3 main.py -u $STAGING \
  --format sarif -o wms.sarif
# upload → GitHub code scanning
```
Findings appear as code-scanning alerts on the diff.

</td>
<td width="33%" valign="top">

### 🏢 Quarterly engagement
```bash
python3 main.py --profile acme.yml \
  --authz-file acme-auth.txt \
  --evidence evidence/ --active
```
One report per target + a fleet index.

</td>
</tr>
</table>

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
confidence chips, `NEW`
badges, print-to-PDF friendly.

</td>
</tr>
<tr>
<td width="33%">

### 📊 CSV
One row per finding with
severity, confidence, tier,
CWE and CVSS columns —
opens straight in a sheet.

</td>
<td width="33%">

### 📑 Markdown
Summary table + a section
per finding. Drop it in a
PR comment, a wiki page or
a Notion doc.

</td>
<td width="33%">

### 🛡️ SARIF 2.1.0
GitHub code scanning,
DefectDojo and Azure
DevOps ingest it directly;
one rule per check id.

</td>
</tr>
</table>

```bash
python3 main.py -u https://example.com -o reports/report.txt     # 📝
python3 main.py -u https://example.com -o reports/report.json    # 🧾
python3 main.py -u https://example.com -o reports/report.html    # 🌈
python3 main.py -u https://example.com -o reports/report.csv     # 📊
python3 main.py -u https://example.com -o reports/report.md      # 📑
python3 main.py -u https://example.com -o reports/report.sarif   # 🛡️
python3 main.py -u https://example.com --format json | jq .summary  # stdout
```

📸 **See a real one:** open **[docs/example-report.html](docs/example-report.html)**
in your browser — also available as [JSON](docs/example-report.json),
[TXT](docs/example-report.txt), [Markdown](docs/example-report.md),
[CSV](docs/example-report.csv) and [SARIF](docs/example-report.sarif).
All six are regenerated from the bundled mock server by
`tools/build_example_report.py`, so documentation can never drift from code.

**Risk score** — a saturating weighted sum (critical `40`, high `20`,
medium `8`, low `3`, info `0`), **multiplied by confidence** (`certain 1.0`,
`firm 0.75`, `tentative 0.4`) and mapped to grades **A–F**, so one critical
finding outranks ten informational ones — and a guess never outranks a fact. 🎯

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
│   ├── banner.py  checks.py  checks_v2.py  db.py  findings.py
│   ├── http_util.py  logo.py  report.py  runner.py  target.py
│   ├── confidence.py  suppress.py  baseline.py  scope.py
│   ├── profile.py  evidence.py  formats.py  diff.py  schemas.py
│   └── kali/          # policy · exec · parsers · reconcile (Kali tools)
├── 🧩 modules/
│   ├── 🇨 portcheck/portcheck.c        🇨➕➕ timing/timing.cpp
│   ├── 🐹 pathfinder/pathfinder.go     🦀 tlscheck/tlscheck.rs
│   ├── 🟢 jscheck/jscheck.js           ⚙️ banner/banner.asm (+ banner.sh)
│   ├── 🐪 robots/robots_parser.pl      💎 cors/cors_check.rb
│   ├── 🐘 php/phpcheck.php             🪟 ps/checks.ps1
├── 🗄️ sql/schema.sql · summary_queries.sql
├── 📖 rules/catalogue.json     # machine-readable check catalogue
├── 🧾 schemas/                 # report-v2 · finding-v2 · evidence-v1
├── 🛠️ tools/                   # catalogue · example-report · annotations
├── 🐚 install.sh        🔨 Makefile
├── 🧪 tests/            # 202 unit tests + kali fixtures + mock server
├── 🎨 logo/             # SVG + 4K PNG branding
├── 📚 docs/             # DISCLAIMER · MODULES · RUNNING · ROADMAP v2 · examples
└── 🤖 .github/workflows/ci.yml
```

---

## 🧪 Testing

```bash
make test              # 🧪 202 offline unit tests (no network, no root)
make check             # ✅ builds what it can, then validates every module's JSON
make lint              # 🧹 shellcheck · perl -c · node --check · ruby -c · php -l
make catalogue         # 📖 regenerate + verify rules/catalogue.json
make schemas           # 🧾 regenerate the JSON schemas
make example-report    # 📸 rebuild docs/example-report.* from the mock server
```

| Suite | Covers |
|:--|:--|
| `tests/test_scan.py` | v1 core: checks, dedupe, scoring, report writers, DB, modules |
| `tests/test_v2.py` | suppression · baseline · confidence · profile · scope · evidence · formats · SARIF · schemas · catalogue · every v2 check pack · CLI guards |
| `tests/test_kali.py` | tool policy (class 4/5 unreachable), parsers on fixtures, exec safety (timeout/flood/nonzero exit), reconcile (corroborate/create/disagree), end-to-end with fake tools |
| CI `v2-contract` job | catalogue freshness, schema drift, all six formats, suppress+baseline+evidence round-trip, batch mode |
| CI `kali-integration` job | policy gate, `shell=True` grep, real nmap install, local mock end-to-end (never a public host) |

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

**v1.0.0** was the foundation: 13 languages, one JSON contract, safe checks.
**v2.0.0 (this release)** turned it into a tool you can put on a schedule and
hand to a customer. ✅

<table>
<tr>
<td width="50%" valign="top">

### ✅ Shipped in v2.0.0
- 🧠 Confidence ladder (`certain`/`firm`/`tentative`) + `--explain`
- 🎯 Baseline diffing (`new` / `known` / `fixed` / `regressed`)
- 🙈 Expiring, justified suppressions
- 📦 Evidence bundles with `curl` replay
- 🔒 Enforced scope + authorization files
- 🗂️ `wms.yml` profiles and batch mode
- 📤 CSV · Markdown · SARIF 2.1.0
- 📖 Generated check catalogue (79 checks)
- 🧾 JSON Schemas for report/finding/evidence
- 🛡️ 16 new check families, tier B method matrix
- 🔧 Kali cross-checks: nmap/sslscan/openssl corroboration, disagreement
  reporting, discovery proposals, `--list-kali` (K1+K2+K3)
- 🧪 198 tests + dedicated CI contract and kali-integration jobs

</td>
<td width="50%" valign="top">

### ⏭️ Planned after v2.0.0
- 🧪 Soft-404 calibration and `--verify-window` (repeat sampling)
- ⚡ Multi-target concurrency, resume, distributed workers
- 🧩 Plugin API (drop-in Python checks) and an MCP server
- 🔔 Notifiers (Slack / Teams / webhook) and a GitHub Action
- 🐳 Docker image + signed releases
- 📚 Remediation playbooks (nginx/Apache/IIS snippets per finding)
- 🖥️ HTTP/2, HTTP/3 and TLS-configuration depth
- 🎛️ HTML report v2 with trend charts

</td>
</tr>
</table>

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
open decisions. What v2.0.0 shipped from that plan is marked **DONE** there.

> [!IMPORTANT]
> v2 splits checks into **safety tiers**: 🟢 Tier A (passive, always on),
> 🟡 Tier B (opt-in probes, `--active` only) and 🔴 Tier C (reserved for
> intrusive checks, gated behind a signed `--authz-file`). v1's entire feature
> set stays Tier A — nothing got louder.

### 🔧 Kali Linux tools — planned, not bolted on

A separate track consumes Kali's **read-only** tools as evidence, never as a
vulnerability scanner: `nmap` and `sslscan` would *corroborate* findings we
already make (upgrading them to `certain`, with the raw XML attached), and
`nmap -sn` would only ever *propose* targets for you to approve. `sqlmap`,
`nikto`, `gobuster` and `hydra` are deliberately **not** on the list — this
tool has to stay runnable on production.

📘 **[docs/KALI-INTEGRATION-PLAN.md](docs/KALI-INTEGRATION-PLAN.md)** — the
30-day plan: tool classification, `wmscore/kali/` adapters, frozen argv
allow-lists, disagreement reporting and the definition of done.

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
      "cvss": 5.3,

      "confidence": "firm",            // optional, v2: certain|firm|tentative
      "tier": "A",                     // optional, v2: A|B|C
      "hint": "why this confidence"    // optional, v2: shown by --explain
    }
  ]
}
```

Both v2 fields are **optional** — a v1 module keeps working untouched, gets a
computed confidence and is treated as tier A.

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
| `header findings downgraded to tentative` | ✅ working as designed: an edge/CDN was detected, so absence-claims can't be proven — verify against the origin or ignore the hint |
| My suppression is ignored | it needs **all three**: `id`, `reason` and a future `expires` — the scanner warns which one is missing |
| Baseline shows everything as "new" | you compared reports from different hosts/schemes — matching is by `(id, url)`, normalize the target |
| `scope: refused out-of-scope request` | that's the guard; add the host to `--scope` **and** your authorization file |
| `--format json` output is not valid JSON | make sure you didn't combine it with `-o` and then redirect stdout; with `-o` the file is clean and stdout carries the human summary (the banner goes to stderr) |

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
