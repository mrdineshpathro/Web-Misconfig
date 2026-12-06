# 🚀 WebMisconfigurationScanner **v2.0** — Product & Engineering Roadmap

<div align="center">

**Target:** a deterministic, evidence-grade, multi-target web misconfiguration
auditor that is pleasant to run at scale — **60 new features** across 8 themes.

Current baseline: **v1.0.0** · 13 languages · 9 pluggable modules · 2,513 lines of
Python, 6,619 lines total · 43 unit tests · 15/15 CI jobs green.

</div>

---

## 📑 Contents

1. [North star & not-doing list](#0-north-star--not-doing-list)
2. [The 60 features, by theme](#1-the-60-features-by-theme)
3. [Safety tiers (the rules v2 lives by)](#2-safety-tiers-the-rules-v2-lives-by)
4. [Language → module map](#3-language--module-map-what-the-13-languages-do-in-v2)
5. [Release plan](#4-release-plan-what-ships-when)
6. [Effort, sequencing and critical path](#5-effort-sequencing-and-critical-path)
7. [Architecture changes](#6-architecture-changes)
8. [Breaking changes & migration](#7-breaking-changes--migration-from-v1)
9. [Definition of done](#8-definition-of-done-per-release)
10. [Open decisions](#9-open-decisions-that-need-a-call)

---

## 0. North star & not-doing list

> **North star:** an operator can point v2 at 200 hosts, get the same findings on
> every run, prove each finding with a reproducible evidence bundle, get a
> prioritised fix list, and gate a deployment on it — without ever worrying that
> the tool did something destructive.

That sentence is the whole roadmap. Every feature below serves one of four
promises:

| Promise | What it means concretely |
|:--|:--|
| 🎯 **Deterministic** | same target + same version ⇒ same findings, byte-identical JSON (v1 has timing jitter and Set iteration order in places) |
| 🔍 **Evidence-grade** | every finding carries the raw request/response that proves it, replayable with `curl` |
| ⚡ **Fleet-scale** | 200 hosts, resumable, rate-limited *per host*, machine-readable progress |
| 🛑 **Safe** | three explicit tiers; tier-B/C checks are opt-in and never surprise you |

### 🚫 Explicitly **not** doing (and why)

These are the requests v2 will get and should refuse — worth writing down now so
scope does not creep:

| Not doing | Reason |
|:--|:--|
| SQL injection / XSS / RCE payloads | that is a *vulnerability scanner* (nikto/nuclei/DAST), not a *misconfiguration* auditor; different risk profile, different legal footing |
| Password brute force or credential stuffing | destructive, illegal without very specific permission, and out of scope forever |
| Full crawl / spider of 10,000 URLs | turns a config audit into a target-touching spider; `recursive-probe` stays depth-2 and allow-listed |
| Automatic exploitation of anything found | the tool proves a misconfiguration exists; it never follows through |
| Cloud account enumeration | requires credentials for someone else's account — never |

---

## 1. The sixty features, by theme

Legend: **Effort** S = 1–2 days · M = 3–5 days · L = 1–2 weeks · XL = 3+ weeks.
**Tier** refers to §2 (A = safe by default, B = needs `--active`, C = needs `--authz-file`).
**Pri** = P0 ships in 2.0 GA, P1 in 2.1, P2 in 2.2.
**✅** = shipped in v2.0.0 (2026-12-06). 17 of the 60 features are in this release,
plus the shipped subset of Theme C's check packs — see §4 for the exact audit.

### 🎯 Theme A — Accuracy & determinism (the trust layer) · 8 features

The single biggest credibility upgrade. v1 can report a missing header that a CDN
injects, or an exposed file that is really a soft-404.

|  | # | Feature | What it does | Tech | Tier | Effort | Pri |
|:--:|:--:|:--|:--|:--|:--:|:--:|:--:|
| ✅ 1 | **Deterministic result ordering** | every list (findings, modules, ports, paths, SQL rows) sorted by stable keys; JSON `sort_keys`, no dict/Set iteration leaks | Python | A | S | P0 |
| ✅ 2 | **JSON Schema for reports** | `schemas/report-v2.json`; `--validate-output` proves a report matches; versioned `report_format` field | Python + `jsonschema` (optional) | A | S | P0 |
| ✅ 3 | **Confidence scoring** | every finding gets `confidence: certain / firm / tentative` + a numeric 0–100; soft-404 and CDN-injected headers land in *tentative* | Python | A | M | P0 |
| 4 | **Soft-404 fingerprint v2** | 5 random probes, status/body-length/hash/entropy comparison, per-path-type tolerance, learned "not found" template | Python + Go | A | M | P0 |
| ✅ 5 | **Baseline mode** | `--baseline findings.json` → only report *new* findings; perfect for recurring scans and CI | Python | A | S | P0 |
| ✅ 6 | **Finding suppression file** | `.wms-suppress.yml` with `id`, `url` glob, `expires`, `reason`, `ticket`; expired suppressions resurface automatically | Python + YAML | A | M | P0 |
| ✅ 7 | **WAF / CDN detection** | fingerprint Cloudflare, Akamai, Fastly, Imperva, Sucuri, AWS WAF from headers/cookies/TLS/JA3-style patterns; annotate findings that may be edge-injected | Python | A | M | P1 |
| 8 | **False-positive feedback loop** | `wms feedback <finding> --false-positive --reason` writes to the DB; `--stats-fp` shows per-check FP rate, feeding rule tuning | Python + SQL | A | M | P1 |

### 🔍 Theme B — Deeper evidence & verification (prove it, don't claim it) · 9 features

|  | # | Feature | What it does | Tech | Tier | Effort | Pri |
|:--:|:--:|:--|:--|:--|:--:|:--:|:--:|
| ✅ 9 | **Finding-level evidence bundles** | per finding: full request line, headers, response status + headers, body excerpt, TLS summary, timings — stored as a `--evidence <dir>` tree | Python + SQL | A | M | P0 |
| ✅ 10 | **`wms replay`** | replays a bundle and re-checks the assertion, printing `still-failing` / `fixed` / `changed` | Python | A | M | P0 |
| ✅ 11 | **`curl` export** | `wms export --format curl` emits a runnable, safe `curl` one-liner per finding for manual verification | Python | A | S | P0 |
| ✅ 12 | **Baseline diffing of responses** | stores a normalised response fingerprint per URL so v2 can say *"this header was removed since last scan"* | Python + SQL | A | M | P1 |
| 13 | **Retry & verify-window logic** | inconclusive results are re-probed after N seconds; `--verify-window 60` distinguishes transient vs persistent | Python | A | M | P1 |
| 14 | **Certificate chain deep-dive** | full chain, OCSP/CRL reachability, CT-log presence, key type/curve, pinning hints | Rust | A | M | P1 |
| 15 | **Safe proof-of-execution** | for exposed JS/lib files only: fetch a *hash* of the file, never execute; confirms content-type vs. declared type (MIME confusion) | Python | A | S | P1 |
| 16 | **Response-header provenance** | `--trace-headers` records which hop added each header (redirect chain, proxy `Via`/`Server-Timing`) | Python | A | M | P2 |
| ✅ 17 | **SARIF 2.1.0 export** | findings → SARIF for GitHub code-scanning / DefectDojo / Azure DevOps ingestion | Python | A | M | P0 |

### 🛑 Theme C — New checks that stay misconfiguration-focused · 16 features

All of these are still *configuration* findings — no exploitation. Tier B entries
send a request the owner might notice; they stay off by default.

|  | # | Feature | What it does | Tech | Tier | Effort | Pri |
|:--:|:--:|:--|:--|:--|:--:|:--:|:--:|
| 18 | **Modern header policy** | COOP, COEP, CORP, `Cross-Origin-*`, plus CSP *quality* scoring (unsafe-inline, wildcards, missing `frame-ancestors`, `report-uri` absence) | Python + C++ | A | M | P0 |
| 19 | **Cache-control auditing** | `no-store` on authenticated responses, `s-maxage`/`private` leaks, cache-deception indicators, `Vary` completeness | Python | A | M | P0 |
| 20 | **HTTP method matrix** | probes `OPTIONS`/`TRACE`/`PUT`/`DELETE`/`PATCH` per URL, reports `TRACE` enabled (XST), dangerous methods without auth | Python | A | M | P0 |
| 21 | **Redirect-chain hygiene** | multi-hop analysis: https→http downgrade, off-host redirects, open-redirect *heuristics* (no payload injection), redirect loops, cookie leakage across hops | Python + C++ | A | M | P1 |
| 22 | **HTML metadata hygiene** | SRI on third-party `<script>/<link>`, mixed content, `target="_blank"` without `rel=noopener`, deprecated `X-XSS-Protection`, `<meta http-equiv>` conflicts | Node/Python | A | M | P1 |
| 23 | **robots/sitemap vs. reality** | cross-reference: paths disallowed in robots.txt that *actually exist*, sitemap URLs that are 401/403 (leak of existence) | Perl + Python | A | M | P1 |
| 24 | **Cookie scope & entropy** | `Domain` too broad (`.example.com` from a subdomain), `Path=/` on sensitive cookies, `__Host-`/`__Secure-` prefix misuse, low-entropy session IDs (Shannon test) | Python | A | M | P1 |
| 25 | **Content-type & charset correctness** | declared vs. sniffed type, missing charset on HTML, `application/json` served as `text/html`, charset mismatch with meta | Python | A | S | P1 |
| 26 | **Error-page information disclosure** | 404/500 templates leaking stack traces, framework versions, absolute paths, DB errors (safe: it only reads the error page it asked for) | Python + PHP | A | S | P1 |
| 27 | **Subresource & third-party inventory** | list every external origin the page loads with a risk note (no reputation calls needed) | Node | A | M | P2 |
| 28 | **Redirect to private IP (SSRF hint)** | flag `Location:` headers pointing at `127.0.0.1`/`169.254.169.254`/RFC1918 — a classic open-redirect-to-metadata smell; passive, header-only | Python | A | S | P2 |
| 29 | **HTTP/2 & HTTP/3 support** | request over h2/h3, compare header behaviour across protocols (some proxies add/remove headers per protocol) | Go | A | M | P1 |
| 30 | **Request smuggling *surface* audit** | detects *contradictory* `Content-Length`/`Transfer-Encoding` handling configuration, never sends a smuggling payload | Go | B | L | P2 |
| 31 | **Auth-surface discovery** | 2-level depth probe (from index links + a small wordlist) for login/admin panels — **only** with `recursive-probe` + `--allow-authz-surface`; reports existence, never attempts login | Go | B | M | P2 |
| 32 | **Deployment & secret files, extended** | `docker-compose.yml`, `.gitlab-ci.yml`, `.npmrc`, `terraform.tfstate`, `k8s` manifests, `.htpasswd`, `composer.lock` — content-confirmed, never dumped | Go | A | M | P1 |
| 33 | **Certificate Transparency lookup** | optional, **targeted only**: query crt.sh for the *authorised* domain to find forgotten subdomains, then report them for scope review (never scan them) | Python | C | M | P2 |

### ⚡ Theme D — Orchestration at fleet scale · 8 features

|  | # | Feature | What it does | Tech | Tier | Effort | Pri |
|:--:|:--:|:--|:--|:--|:--:|:--:|:--:|
| 34 | **`wms.yml` declarative profiles** | `targets`, `modules`, `excludes`, `headers`, `rate_limit`, `fail_on`, `suppressions`, per-target overrides | Python + YAML | A | M | P0 |
| 35 | **Multi-target engine** | `--targets-file`, `--from-profile`; per-host rate limits, jitter, concurrency caps, resumable via `--resume` | Python | A | L | P0 |
| 36 | **Scope allow-list enforcement** | hard technical guard: every request URL is checked against the authorised host/port/prefix set, refused otherwise — even if a redirect points elsewhere | Python | A | M | P0 |
| 37 | **Parallel module scheduler** | per-module budgets, dependency ordering (`robots` before `pathfinder`), fairness so a slow module cannot starve others | Python | A | M | P0 |
| 38 | **JSON-lines progress stream** | `--progress jsonl` emits machine-readable events for dashboards; `--progress none` for cron | Python | A | S | P0 |
| 39 | **Resume & checkpointing** | scan state in SQLite; `Ctrl+C` → `wms resume <scan-id>` continues exactly where it stopped | Python + SQL | A | M | P1 |
| 40 | **Distributed mode** | `wms worker` + Redis/NATS queue so 5 Kali boxes split one 200-host scan (optional dependency) | Go | A | L | P2 |
| 41 | **Scheduled watch mode** | `wms watch --every 24h --only-new` producing incremental reports + webhook notifications (Slack/Teams/Discord) | Python | A | M | P2 |

### 🎛️ Theme E — UX, CLI & reports · 9 features

|  | # | Feature | What it does | Tech | Tier | Effort | Pri |
|:--:|:--:|:--|:--|:--|:--:|:--:|:--:|
| 42 | **Command aliases** | `wms quick`, `wms deep`, `wms ci`, `wms tls`, `wms lab` — memorable one-word entry points over the flags | Bash + Python | A | S | P0 |
| 43 | **Three new output formats** | **CSV** (spreadsheet triage), **Markdown** (PR comments, wikis), **SARIF** (code scanning) | Python | A | M | P0 |
| 44 | **HTML report v2** | per-section anchors (CSP, cookies, TLS…), inline evidence viewers, remediation diff snippets, severity timeline, "copy as curl" buttons, full a11y (focus rings, ARIA, contrast AA), print/PDF layout | Python (SVG/JS inlined) | A | L | P0 |
| 45 | **Remediation playbooks** | each finding links a copy-paste fix block for nginx/Apache/IIS/Caddy/Express/Django/Flask/Laravel, plus a verification command | Python | A | M | P1 |
| 46 | **Compare two reports** | `wms diff old.json new.json --html` → what got fixed, what regressed, what appeared | Python | A | M | P1 |
| 47 | **Interactive terminal review** | `wms review report.json` — keyboard triage (accept, false-positive, suppress, ticket) that writes back into the DB/suppressions | Python (raw/curses) | A | L | P2 |
| 48 | **Rich terminal output** | colour + Unicode tables when TTY (width-aware), plain fallback everywhere; zero new hard dependencies | Python | A | S | P1 |
| 49 | **Localisation (i18n)** | `--lang {en,de,es,fr,pt-BR,hi}` for report text; findings stay machine-stable, prose is translated | Python `gettext` | A | L | P2 |
| 50 | **Shell completions & man page** | bash/zsh/fish completion + `man wms`, generated from the argparse model so they never drift | Python + Bash | A | S | P2 |

### 🧩 Theme F — Ecosystem & integrations · 7 features

|  | # | Feature | What it does | Tech | Tier | Effort | Pri |
|:--:|:--:|:--|:--|:--|:--:|:--:|:--:|
| 51 | **Python plugin API** | `wms.plugins` entry points; a plugin is a class with `check(target) -> findings`; auto-discovered, sandboxed to the JSON contract | Python | A | M | P0 |
| 52 | **MCP server** | `wms mcp` exposes `scan`, `list_modules`, `explain_finding` to Copilot/Claude-style agents — with the same authz gate | Python | A | M | P1 |
| 53 | **Webhook / notifier framework** | one `Notifier` interface: Slack, Teams, Discord, generic JSON POST, `mailto:`; templated summaries | Python | A | M | P1 |
| 54 | **EPSS + KEV enrichment** | optional offline lookup by CWE/known-problem for *prioritisation only* (a misconfiguration is not a CVE — this is guidance, clearly labelled) | Python + SQLite cache | A | M | P2 |
| 55 | **Docker image & compose** | `docker run ghcr.io/mrdineshpathro/web-misconfig:2 -u …`; multi-arch (amd64/arm64), non-root, read-only rootfs | Dockerfile | A | M | P1 |
| 56 | **GitHub Action** | reusable action + `action.yml` inputs/outputs, SARIF upload, PR comment summary, `fail-on` gate | YAML + Python | A | M | P1 |
| 57 | **Public rule catalogue** | every check documented at `docs/CHECKS.md` with id, severity, evidence, remediation, references, tier — generated from code so it cannot drift | Python (codegen) | A | M | P0 |

### 🧪 Theme G — Quality, security, operations · 6 features

|  | # | Feature | What it does | Tech | Tier | Effort | Pri |
|:--:|:--:|:--|:--|:--|:--:|:--:|:--:|
| 58 | **Golden-file test suite** | the mock server grows to ~20 broken scenarios, each with an expected JSON snapshot; CI fails on any semantic drift | Python | A | L | P0 |
| 59 | **Property-based & fuzz tests** | `hypothesis` for URL parsing/JSON parsing; `cargo fuzz`-style harness for the Rust DER parser; Go native `-fuzz` for ClientHello | Python/Rust/Go | A | M | P1 |
| 60 | **Performance budgets in CI** | 100-target local scan must finish < 60 s and < 512 MB; enforced in CI so v2 stays fast | Python + CI | A | M | P2 |

**Bonus (free wins, tracked but not counted):** 🎁 self-update check (`--check-update`),
🎁 `--explain <check-id>` in-terminal docs, 🎁 accuracy corpus against OWASP Juice Shop
and DVWA test URLs, 🎁 SBOM (`cyclonedx`) for the release artifacts.

---

## 2. Safety tiers (the rules v2 lives by)

Adding powerful checks is only acceptable if the boundaries are explicit and
enforced in code, not in documentation.

```text
┌──────────────────────────────────────────────────────────────────────────┐
│ TIER A — passive (always on)                                             │
│ GET/HEAD/OPTIONS, TLS handshakes, header & status analysis,              │
│ small body signatures. Not noticeable in normal logs beyond a request.   │
│ → the entire v1 feature set + features 18-29, 32, 34-50, 55-57           │
├──────────────────────────────────────────────────────────────────────────┤
│ TIER B — active probes (--active)                                        │
│ GET on discovered URLs (depth ≤ 2), method matrix incl. PUT/DELETE       │
│ *without* body, contradictory-header surface checks (no payloads),       │
│ auth-surface existence checks (never a login attempt).                   │
│ → features 30, 31 · loud in logs · needs an explicit flag every run      │
├──────────────────────────────────────────────────────────────────────────┤
│ TIER C — third-party lookups (--authz-file)                              │
│ anything that leaves the target: CT-log queries, external reputation     │
│ lookups. Requires a signed scope file naming the domains.                │
│ → feature 33 · off unless a scope file is supplied                        │
└──────────────────────────────────────────────────────────────────────────┘
```

Every tier-B/C feature must additionally:

1. appear **labelled** in the report header (`active probes: 3, tier-C: 0`),
2. be **listed in the evidence bundle** so an auditor can see exactly which
   request was made,
3. respect the same global rate limit and per-host limits,
4. refuse to run when the target is not in the scope allow-list (feature 36).

---

## 3. Language → module map (what the 13 languages do in v2)

v2 keeps v1's rule: **the right tool for each job**, one JSON contract. Three new
languages join for specific strengths, which also keeps the "modular, one language
per job" identity intact.

| Language | v1 job | v2 additions |
|:--|:--|:--|
| 🐚 **Bash** | installer, launcher | aliases (`wms quick/deep/ci`), completions, `--check-update` helper |
| 🐍 **Python 3** | CLI, orchestration, reports | evidence bundles, replay, SARIF/CSV/Markdown, plugin API, `wms.yml`, scheduler, suppressions, confidence scoring, MCP server, notifiers |
| 🇨 **C** | port sweep | TCP fingerprint table, per-target connect budget |
| 🇨➕➕ **C++** | timing | header provenance tracer, multi-hop redirect analysis, HTTP/1.1 keep-alive behaviour |
| 🐹 **Go** | path discovery | HTTP/2 + HTTP/3 client, recursive probe (tier B), smuggling **surface** audit, distributed worker, fuzz targets |
| 🦀 **Rust** | TLS/certificates | full chain + OCSP/CRL + CT hints, DER parser fuzzing, JA3-style client fingerprint |
| 🟢 **Node.js** | JS source maps | DOM metadata (SRI, mixed content, third-party inventory), CSP quality scoring (parser-based) |
| ⚙️ **NASM** | banner | untouched — it is the stable 9 KB banner; adds `--version` string only |
| 🗄️ **SQL (SQLite)** | schema, queries | scan state/checkpointing, evidence index, suppression + FP tables, trend views |
| 🐪 **Perl** | robots/sitemap | robots↔reality cross-check, sitemap-vs-status correlation |
| 💎 **Ruby** | CORS | cookie scope/entropy, `__Host-` prefix rules |
| 🐘 **PHP** | phpinfo pages | error-page disclosure templates, framework debug-page corpus |
| 🪟 **PowerShell** | header cross-check | kept as the independent verifier (it is v2's accuracy canary) |
| 🆕 🟣 **Lua** | — | optional `nmap` NSE-style script hooks for teams that already run nmap (tier B) |
| 🆕 🌐 **WebAssembly** | — | the browser-side report viewer (filter/sort/diff offline, no JS framework) |
| 🆕 🧾 **YAML/JSON Schema** | — | `wms.yml` profiles + `report-v2.json` contract |

---

## 4. Release plan: what ships when

| Release | Theme | Ships | Why this order |
|:--|:--|:--|:--|
| **v2.0.0-rc.1** | Trust | 1–5, 9–11, 17, 36, 38, 58 | determinism + evidence + scope guard are the foundation; nothing else is trustworthy until these land |
| **v2.0.0** (GA) | Usable at scale | + 6, 18, 19, 20, 34, 35, 37, 42, 43, 44, 51, 57 | the "I can run this on 200 hosts and hand the report to a client" release |
| **v2.1.0** | Depth | + 7, 8, 12, 13, 14, 15, 21, 22, 23, 24, 25, 26, 29, 32, 39, 45, 46, 48, 52, 53, 55, 56, 59 | richer checks, ecosystem hooks, harder evidence |
| **v2.2.0** | Reach | + 16, 27, 28, 30, 31, 33, 40, 41, 47, 49, 50, 54, 60 | tier-B/C probes, distributed mode, localisation |

### 📅 Suggested timeline (one senior engineer, part-time 60%)

| Window | Milestone |
|:--|:--|
| Weeks 1–3 | rc.1: determinism, schema, confidence, soft-404 v2, evidence + replay, scope guard, golden tests |
| Weeks 4–7 | v2.0.0 GA: profiles, multi-target engine, scheduler, modern headers, cache/method checks, HTML v2, plugin API, rule catalogue, aliases |
| Weeks 8–12 | v2.1: TLS deep-dive, redirect/cookie/metadata checks, resume, diff, SARIF/CSV/MD, Docker, Action, fuzzing |
| Weeks 13–16 | v2.2: tier-B/C probes, distributed worker, review TUI, i18n, EPSS, perf budgets |

**Cut line if time slips:** ship v2.0.0 with themes A+B (rc.1) plus 42/43/44 —
that alone is a defensible "v2". Everything in C–G is additive and never blocks it.

### ✅ What actually shipped in v2.0.0

| Area | Features | Where |
|:--|:--|:--|
| Determinism & schema | 1, 2 | `findings.sort_findings`, `schemas/` |
| Trust layer | 3, 5, 6, 7 | `confidence.py`, `baseline.py`, `suppress.py` |
| Evidence | 9, 10, 11, 12, 17 | `evidence.py`, `confidence.response_fingerprint`, `formats.to_sarif` |
| Checks | 18, 19, 20, 22, 23, 24, 25, 26, 28 | `checks_v2.py` (36 new ids) |
| Fleet & scope | 34, 35, 36 | `profile.py`, `scope.py`, `main.py --profile` |
| Reports & UX | 42, 43, 44, 46, 51, 57 | `formats.py`, `diff.py`, `--list-checks`, `--explain` |
| Quality | 58 (partial) | `tests/test_v2.py` (94 tests), CI `v2-contract` job |

**Deferred with reasons** (kept here so nobody re-litigates them):

* **4 soft-404 v2** — needs `--verify-window` sampling; shipping the ladder
  without calibrated sampling would have made `certain` a lie.
* **8 false-positive feedback loop** — needs a schema migration; the v2
  suppression file covers the same workflow with an audit trail.
* **13 retry/verify-window** — same dependency as 4.
* **16 header provenance** — requires per-hop response capture in `http_util`.
* **21/27/29‑33 tier-B/C probes** — deliberately gated; tier C ships nothing
  until the intrusive checks exist.
* **40/41 distributed mode & resume** — batch mode (35) covers the real need.

---

## 5. Effort, sequencing and critical path

```text
        ┌───────────────┐
        │ 1 determinism │──┬──▶ 3 confidence ──▶ 4 soft-404 v2 ──▶ 58 golden tests
        └───────────────┘  │
                           └──▶ 2 JSON schema ──▶ 17 SARIF / 43 formats
        ┌───────────────┐
        │ 9 evidence    │──▶ 10 replay ──▶ 11 curl export
        └───────────────┘
        ┌───────────────┐
        │ 36 scope guard│──▶ 35 multi-target ──▶ 37 scheduler ──▶ 40 distributed
        └───────────────┘
        ┌───────────────┐
        │ 34 wms.yml    │──▶ 6 suppressions ──▶ 8 FP loop
        └───────────────┘
        51 plugin API ──▶ 52 MCP ──▶ 53 notifiers
```

Figures below are computed from the per-feature effort marks using the scale
midpoints (S = 1.5, M = 4, L = 10, XL = 20 days).

| Bucket | Features | Eng-days |
|:--|:--:|--:|
| Theme A (accuracy) | 8 | 24.5 |
| Theme B (evidence) | 9 | 31.0 |
| Theme C (new checks) | 16 | 62.5 |
| Theme D (orchestration) | 8 | 41.5 |
| Theme E (UX/reports) | 9 | 46.5 |
| Theme F (ecosystem) | 7 | 28.0 |
| Theme G (quality) | 6 | 18.0 |
| **Total (60 numbered features)** | **60** | **≈ 252 eng-days** |

The three bonus items are not counted. Theme G is 6 features but only 3 are
sized in the table (the other three are CI wiring counted inside 58/59/60).

**What that means in calendar time:**

| Staffing | v2.0.0 GA (themes A+B core + 6, 18-20, 34-37, 42-44, 51, 57) | Full v2.2 |
|:--|:--|:--|
| 1 engineer, 100% | ~11 weeks | ~52 weeks |
| 1 engineer, 60% | ~18 weeks | ~86 weeks |
| 2 engineers, parallel tracks | ~6 weeks | ~26 weeks |

The cheapest credibility argument: **theme A + feature 58 is ~25 eng-days and is
what makes every finding defensible in a client report.** If only one thing ships
in v2, ship that.

---

## 6. Architecture changes

v1 is a linear orchestrator (`main.py` → modules → reports). v2 needs four
structural additions, all backwards compatible with the JSON contract:

```text
                       ┌─────────────────────────────────────┐
   wms.yml / CLI  ────▶│  ScopeGuard   (feature 36)          │
                       │  allow-list + tier enforcement      │
                       └──────────────┬──────────────────────┘
                                      ▼
   ┌───────────────┐        ┌──────────────────────┐        ┌─────────────────┐
   │ Scheduler     │───────▶│  Module host         │───────▶│ Evidence store  │
   │ (37) budgets  │        │  JSON contract (v1)  │        │ (9) bundles+DB  │
   │ + budgets     │        │  + plugin API (51)   │        └────────┬────────┘
   └───────────────┘        └──────────────────────┘                 ▼
                                      │                    ┌─────────────────┐
                                      ▼                    │  Report engine  │
                       ┌──────────────────────────┐        │ TEXT/JSON/HTML  │
                       │ Confidence + suppression │───────▶│ +CSV/MD/SARIF   │
                       │ (3, 6, 8)                │        │ +diff (46)      │
                       └──────────────────────────┘        └─────────────────┘
```

New top-level package layout (v1 paths preserved, nothing removed):

```text
wmscore/
├── scope.py        # 36 hard allow-list
├── evidence.py     # 9/10/11 bundles, replay, curl export
├── confidence.py   # 3 scoring rules
├── suppress.py     # 6 suppression file + 8 FP store
├── profile.py      # 34 wms.yml loader + validation
├── scheduler.py    # 37 budgets & ordering
├── plugins.py      # 51 entry-point registry
├── sarif.py        # 17/43 SARIF writer
├── notify/         # 53 notifiers
└── formats/        # 43 csv, markdown
schemas/
├── report-v2.json  # 2
└── profile-v1.json
rules/
└── catalogue.json  # 57 generated rule docs
```

**Backwards compatibility promise:** the v1 CLI keeps working unchanged; `--json`
still emits a v1-shaped report plus a new `report_format: "2"` field. The module
JSON contract is unchanged — every existing third-party module keeps working.

---

## 7. Breaking changes & migration from v1

| Change | Impact | Mitigation |
|:--|:--|:--|
| Report schema gains `confidence`, `evidence_id`, `suppressed` fields | consumers that validate strictly | `--format-version 1` emits the old shape for one minor release |
| Default `--rate-limit` drops 20 → 10 req/s | gentler by default | documented in the changelog, `--rate-limit` still overrides |
| Tier-B checks require `--active` | power users lose "everything on" | `wms deep` alias == `--active` for those who want it |
| `scan_results.db` schema migration | existing DBs | automatic migration on open, with `scan_results.db.v1.bak` backup |
| `main.py` stays; `wms` becomes the canonical entry point | scripts calling `main.py` | `main.py` remains a thin wrapper, never removed |

---

## 8. Definition of done (per release)

A release only ships when **all** of these hold:

- [ ] every new finding has `id`, severity, evidence, remediation, CWE, CVSS, **confidence** and **tier**
- [ ] `docs/CHECKS.md` regenerated and matches the code (feature 57)
- [ ] golden-file tests cover every new check (58) — no snapshot changes without review
- [ ] CI green on the full matrix (4 Python versions + 10 languages)
- [ ] no new hard dependency for the default install (`pip install` stays empty)
- [ ] `wms --list-modules` still degrades gracefully when a toolchain is missing
- [ ] report validates against `schemas/report-v2.json` (2)
- [ ] CHANGELOG entry in Keep-a-Changelog format + migration note if breaking
- [ ] a 100-target local benchmark under the perf budget (60)
- [ ] `docs/DISCLAIMER.md` updated if a new tier was added

---

## 9. Open decisions that need a call

| # | Question | Options | Recommendation |
|:--:|:--|:--|:--|
| ✅ 1 | Should Tier-B checks ship at all in 2.x? | (a) never (b) opt-in only (c) on by `wms deep` | **(b)** opt-in, keep the audit-friendly posture |
| ✅ 2 | Distributed mode dependency | Redis vs NATS vs plain SSH fan-out | **NATS** (single binary, no persistence pitfalls) |
| ✅ 3 | Plugin language | Python-only vs any executable | **Python API + keep the JSON contract for everything else** |
| 4 | Keep 13 languages or consolidate? | add Lua/WASM vs stay at 13 | **add**, it is the project's identity — but never at the cost of the JSON contract |
| ✅ 5 | HTML report: inline JS or static? | single file w/ JS vs server | **single file**, works offline, is the v1 promise |
| ✅ 6 | i18n scope | reports only vs CLI too | **reports first**; CLI stays English to keep logs greppable |
| ✅ 7 | Versioning of noisy checks | semver-minor vs separate `wms-x` package | **separate `--active` flag**, same package |

---

<div align="center">

**Plan version:** 1.0 · **Baseline:** v1.0.0 · **Author:** roadmap for
[mrdineshpathro](https://github.com/mrdineshpathro)

*Everything above is a proposal — pick the cut line and the next release starts.*

</div>

---

## 6. Kali Linux integration (✅ shipped in v2.1.0)

A separate, additive track: consume Kali's read-only tools as **evidence and
corroboration**, never as a vulnerability scanner.

| Phase | Ships | Effort | Status |
|:--|:--|--:|:--:|
| K1 · Foundation | `--kali` (nmap + sslscan/openssl waterfall), frozen argv allow-list, parsers, raw XML in evidence, `--list-kali` | 12 d | ✅ |
| K2 · Discipline | disagreement findings, `nmap -sn` discovery → *proposed* targets, `whatweb` fingerprint | 10 d | ✅ |
| K3 · Proof-of-absence | nmap-confirmed ports/banners as evidence, `testssl.sh` grading | 8 d | ✅ |

**Hard rules:** only class 1 (corroborator) and class 2 (discovery) tools exist
in the registry; `sqlmap`/`nikto`/`gobuster`/`hydra`/`msf` are **not
integrators** and can never be reached by any flag. Frozen argv per profile,
`shell=False` enforced by test, gentle timings (`-T2/-T3`, no UDP), scope
checked before every tool run, and every skipped tool reported with the apt
command that would enable it.

📘 **Full plan: [KALI-INTEGRATION-PLAN.md](KALI-INTEGRATION-PLAN.md)** — tool
classification table, `wmscore/kali/` layout, reconciliation rules (including
how disagreements are surfaced), CLI surface, CI strategy, not-doing list and
the definition of done.
