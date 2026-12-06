# Running WebMisconfigurationScanner on Kali Linux — step by step

This is the copy-paste walkthrough. Every command is meant to be typed in the
Kali terminal, in order. Total time on a fresh Kali VM: about 5 minutes
(mostly `apt`).

> Reminder: only scan systems you own or are explicitly authorised to test.
> See [DISCLAIMER.md](DISCLAIMER.md).

---

## 0. What you need

* Kali Linux 2023.x or newer (Debian/Ubuntu/Parrot work too), 2 GB RAM,
  internet access for the installation.
* A target you control: a lab VM, `testphp.vulnweb.com`-style deliberately
  vulnerable site, or your own domain.

## 1. Open a terminal and get the code

```bash
cd ~
git clone https://github.com/mrdineshpathro/Web-Misconfig.git
cd Web-Misconfig
ls
```

Expected: `install.sh`, `main.py`, `wmscore/`, `modules/`, `sql/`, `tests/`,
`logo/`, `docs/`, `Makefile`, `README.md`.

No `git`? Then:

```bash
sudo apt update && sudo apt install -y git
```

## 2. Read the installer (30 seconds, recommended)

```bash
less install.sh      # q to quit
```

## 3. Install everything

```bash
sudo ./install.sh
```

What you will see:

1. the banner,
2. `[+] Kali Linux detected (...)`,
3. a package list with `[have]` / `[new ]` / `[skip]` per package,
4. `[build]`/`[ ok ]`/`[skip]` lines per native module,
5. `[+] installed /usr/local/bin/webmisconfig`,
6. a module availability table.

If apt cannot provide PowerShell (`powershell` is not in every Kali source),
the installer prints the Microsoft-repo commands and continues — the `ps`
module is simply skipped.

### Smaller installs

```bash
sudo ./install.sh --minimal   # python + C/C++ only, ~40 MB
sudo ./install.sh --no-apt    # everything is already installed
```

## 4. Check what is ready

```bash
webmisconfig --list-modules
```

```
  READY  tlscheck     [tls    ] TLS protocol/certificate checker (Rust)
  READY  pathfinder   [paths  ] Concurrent sensitive-path discovery (Go)
  READY  timing       [banner ] Response-timing analyser + header cross-check (C++)
  READY  portcheck    [ports  ] Open port / banner grabber (C, prebuilt binary)
  READY  jscheck      [js     ] Source-map & secret detection in public JS (Node.js)
  READY  robots       [robots ] robots.txt / sitemap.xml parser (Perl)
  READY  cors         [cors   ] CORS misconfiguration checker (Ruby)
  READY  php          [php    ] Exposed phpinfo / debug page check (PHP CLI)
  READY  ps           [headers] Header checks through PowerShell (pwsh)
```

`SKIP` lines tell you the exact `apt install` command to fix them. The Python
core checks (headers, cookies, redirect, directory listing, banners) are always
available.

## 5. Test on your own machine first (recommended)

The repository ships a deliberately misconfigured server for exactly this:

```bash
# terminal 1: start the deliberately broken mock site
python3 tests/mock_server.py --port 8080 --https-port 8443

# terminal 2: scan it
webmisconfig -u http://127.0.0.1:8080 --allow-private --i-have-permission
```

`--allow-private` is required because the scanner refuses loopback and RFC1918
targets unless you say so — a guard against accidentally scanning your
employer's network.

You should see ~20 findings, including a critical AWS key in
`/static/app.js`, an exposed `.git/HEAD`, a directory listing and a wildcard
CORS header. Stop the mock server with `Ctrl+C` in terminal 1.

## 6. Your first real scan

```bash
webmisconfig -u https://your-target.example
```

```
  AUTHORIZATION CONFIRMATION
  ------------------------------------------------------------------
  Target     : https://your-target.example/
  Only scan systems you own or have WRITTEN permission to test.
  Unauthorized scanning is illegal in most jurisdictions.
  ------------------------------------------------------------------
  Type "yes" (and press Enter) to confirm authorization: yes
```

Then:

```
[+] Authorized: interactive confirmation by kali
[*] Target: https://your-target.example/ | threads=8 timeout=10.0s rate-limit=20.0/s
[*] Modules: tlscheck, pathfinder, timing, portcheck, jscheck, robots, cors, php, ps + python-core
  | [############----------------]  50% 8/16  6.2s pathfinder: 4 finding(s)
[FINDING] [critical] Exposed environment file (/.env)  (https://your-target.example/.env)
...
  SUMMARY  target=https://your-target.example/
  findings=14  critical=1 high=3 medium=6 low=3 info=1
  risk score=74/100 (grade E)  duration=11.4s  requests=63
```

## 7. Produce a report

```bash
webmisconfig -u https://your-target.example --i-have-permission \
  -o reports/your-target.html
```

Then open it:

```bash
firefox reports/your-target.html &
# or, on a headless box, copy it to your workstation:
scp reports/your-target.html you@laptop:
```

The HTML report is self-contained (no internet needed to view it), has the
logo embedded, severity filter buttons and a print stylesheet (Ctrl+P → PDF).

Other formats:

```bash
-o reports/target.json     # machine readable / CI
-o reports/target.txt      # plain text / e-mail / ticket
```

## 8. Tune the scan for production systems

```bash
webmisconfig -u https://prod.example --i-have-permission \
  --rate-limit 5 --timeout 15 --threads 4 \
  --exclude ports --modules tls headers cors js \
  -o reports/prod.html
```

`--rate-limit 5` sends at most 5 requests per second — polite, and unlikely to
trip a WAF. `--exclude ports` skips the port scan (the noisiest part).

## 9. Use it in automation / CI

```bash
# exit code 2 when anything high or critical exists
webmisconfig -u https://staging.example --i-have-permission \
  --quiet --fail-on high --no-db -o reports/staging.json
echo $?          # 0 = clean enough, 2 = threshold hit, 1 = error
```

## 10. Keep a history and query it

Every scan is stored in `scan_results.db` automatically.

```bash
webmisconfig --show-stats

sqlite3 -header -column scan_results.db \
  "SELECT id, target, grade, risk_score, finding_count
   FROM v_scan_summary ORDER BY id DESC LIMIT 10;"

# the ten checks that fire most often in your environment
sqlite3 -header -column scan_results.db \
  "SELECT check_id, severity, COUNT(*) hits FROM findings
   GROUP BY 1,2 ORDER BY hits DESC LIMIT 10;"
```

All ready-made queries: `sql/summary_queries.sql`.

## 11. Update the tool later

```bash
cd ~/Web-Misconfig
git pull
make all                      # rebuild the native modules
sudo ./install.sh --no-apt    # refresh the launcher (no apt again)
```

## 12. Uninstall

```bash
sudo rm -f /usr/local/bin/webmisconfig /usr/local/bin/wms
rm -rf ~/Web-Misconfig        # plus your reports, if you no longer need them
```

Packages stay installed; remove them with `sudo apt purge golang-go rustc
cargo nasm nodejs ruby php-cli` if you want the disk space back.

---

## Quick reference card

```bash
webmisconfig -u URL                                  # interactive auth
webmisconfig -u URL --i-have-permission              # non-interactive
webmisconfig -u URL -o report.html                   # HTML report
webmisconfig -u URL -o report.json --modules tls js  # selected modules
webmisconfig -u URL --rate-limit 5 --exclude ports   # gentle mode
webmisconfig -u URL --fail-on high --quiet           # CI gate (exit 2)
webmisconfig --list-modules                          # module status
webmisconfig --show-stats                            # scan history
webmisconfig --build                                 # rebuild native modules
```

Keyboard: `Ctrl+C` stops cleanly (exit 130) and still writes the report.

## Troubleshooting quick hits

| Problem | Fix |
|---|---|
| `webmisconfig: command not found` | `export PATH="/usr/local/bin:$PATH"` or run `python3 main.py …` |
| `permission denied: ./install.sh` | `chmod +x install.sh` |
| module skipped, toolchain missing | `sudo apt install <pkg>` then `make <module>` |
| `--allow-private` error | intended for lab targets; re-run with the flag |
| scan is slow | `--timeout 5 --exclude ports --threads 16` |
| too noisy for the target | `--rate-limit 2 --modules headers tls` |
| report looks empty | the target may block the scanner: check `--verbose` output |

---

## v2 walkthrough: drift, suppression, evidence

A realistic weekly routine against an approved target.

```bash
# 1. First run: full report + JSON baseline
webmisconfig -u https://staging.example.com --i-have-permission \
  -o reports/week-00.html --format html

# 2. Accept one known risk, with an owner and an expiry
webmisconfig --init suppress          # writes .wms-suppress.yml
$EDITOR .wms-suppress.yml             # add id + reason + expires

# 3. Every week after: only what changed, with evidence to back it
webmisconfig -u https://staging.example.com --i-have-permission \
  --baseline reports/week-00.json \
  --suppress .wms-suppress.yml \
  --evidence evidence/week-01 \
  -o reports/week-01.sarif

# 4. Something new appeared? Verify it by hand in one command
jq -r .replay evidence/week-01/HDR-CSP-*.json | bash

# 5. Done for the quarter? Batch the whole estate from one profile
webmisconfig --profile acme.yml --authz-file authorization.txt --active
```

### Reading the numbers

| Field | Where | Meaning |
|:--|:--|:--|
| `risk_score` | summary | 0–100, confidence-weighted, maps to grade A–F |
| `confidence_summary` | report | how many findings are `certain`/`firm`/`tentative` |
| `baseline.new` | report | findings that were **not** in the baseline report |
| `baseline.fixed` | report | findings from the baseline that are now gone |
| `suppression.active` | report | how many suppression rules are in force |
| `scope.refused_requests` | report | requests the scope guard blocked |

### Exit codes in a pipeline

| Code | Meaning | Typical handling |
|:--:|:--|:--|
| `0` | clean / nothing new | continue |
| `1` | usage, target or profile error | fail the job |
| `2` | `--fail-on` threshold hit, new findings, or `--diff` regressions | open a ticket |
| `130` | interrupted | re-run |

> Suppressed findings never trigger `--fail-on`, but they are always still in
> the report. If a rule hides something you later care about, delete the rule —
> the finding reappears with its original severity.
