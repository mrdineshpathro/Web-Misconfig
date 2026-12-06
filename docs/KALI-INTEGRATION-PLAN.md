# 🔧 Kali Linux Integration Plan — putting Kali's tools *inside* the scanner

**Status:** ✅ **SHIPPED in v2.1.0** (K1 + K2 + K3 implemented — see §12)
**Release:** v2.1.0 · **Original target:** v2.1.0 (integration) → v2.2.0 (native matchers)
**Branch:** `arena/d49a92ac-web-misconfig` · **Baseline:** v2.0.0 (`1b43d9c`)

---

## 0. The one-line strategy

> **We do not wrap Kali's tools as subprocesses. We consume their structured
> output as evidence, and let our own engine own the verdict.**

Kali ships ~600 tools. 90 % of them are *offensive* (exploitation, credential
attacks, payload delivery), and bolting them onto an auditor that promises
"safe, non-destructive, authorized-only" would destroy the product's single
biggest asset: **it can be run on production with permission.**

So the plan is deliberately narrow. Kali tools are used for exactly three
things:

| Use | Why it is safe | Example tools |
|:--|:--|:--|
| 🧾 **Corroboration** — prove a finding we already made, from a second engine | read-only, no payloads | `nmap`, `sslscan`, `openssl`, `testssl.sh` |
| 🗺️ **Discovery** — find *what* to scan (hosts, ports, paths, tech) | read-only enumeration | `nmap` (discovery scripts), `curl`, `dnsrecon` (passive), `whatweb` |
| ✅ **Verification** — an operator re-proves a finding by hand | human-driven, out of band | `curl`, `nmap`, `testssl.sh`, `sslscan` |

And one thing they are **never** used for: turning this into a vulnerability
scanner. That stays in the not-doing list (§8).

---

## 1. Current architecture (what we plug into)

```
main.py  (CLI, profiles, scope, suppression, baseline, evidence)
  ├── python-core   checks.py + checks_v2.py        ← in-process
  └── runner.py     SPECS → subprocess → JSON       ← the extension point
        │
        ├── probe   modules  (argv = target URL)     tlscheck, pathfinder,
        │                                            timing, portcheck
        └── service modules  (stdin = JSON ctx)      jscheck, robots, cors,
                                                     php, ps
```

Two facts that make this plan cheap:

1. **The JSON contract already absorbs anything.** `normalize()` plus
   `ModuleSpec(kind="service")` means a new tool needs *no* changes to
   reports, scoring, dedupe, suppression, baseline or evidence — it just
   prints findings.
2. **`module_status()` already gives graceful skip.** A missing `nmap` becomes
   `[SKIP] nmap not installed — apt install nmap`, exactly like `rustc` today.

What is *missing* and must be built first:

| Gap | Why it blocks Kali integration |
|:--|:--|
| No **binary output mode** | `nmap -oX`, `sslscan --xml=`, `testssl.sh --jsonfile` emit XML/JSON. Our `_run()` captures text and `_extract_json()` wants JSON. |
| No **parser layer** | Tool output is a *document*, not findings. Someone must map `nmap` XML → `PORT-OPEN` with evidence. |
| No **tool policy** | Tier A must never silently launch an offensive tool. Needs a hard, testable restriction. |
| No **corroboration merge** | v2 upgrades confidence to `certain` when two modules agree (`[confirmed by X]`). Second-engine agreement must flow through that path. |
| No **per-tool timeout/args allow-list** | An operator-supplied `nmap` argument could become `--script vuln`. Must be impossible. |

---

## 2. Tool classification (the heart of the plan)

Every candidate is assigned a class. **Only class 1 and 2 ship.**

| Class | Meaning | Ships? | Gate | Examples |
|:--:|:--|:--:|:--|:--|
| 🟢 **1 · Corroborator** | read-only, single-target, no payloads, deterministic output | ✅ | tier A (`--kali`) | `nmap` (service/version), `sslscan`, `openssl s_client`, `testssl.sh`, `curl` |
| 🔵 **2 · Discovery** | read-only enumeration, possibly multi-host | ✅ | tier B (`--active --kali`) | `nmap -sn`, `nmap --script=http-headers`, `whatweb`, `dnsrecon -t std` |
| 🟡 **3 · Verifier** | interactive human tool, never automatic | 📖 docs only | operator | `nikto`, `wpscan --enumerate u`, `gobuster`, `ffuf`, `nuclei -t misconfig` |
| 🔴 **4 · Offensive** | exploits, brute-forces, injects, evades | ❌ never | — | `sqlmap`, `hydra`, `metasploit`, `msfvenom`, `burp intruder`, `responder`, `aircrack-ng`, `john`, `hashcat` |
| ⚫ **5 · Host-level** | attacks the *box* the scanner runs on | ❌ never | — | `ettercap`, `tcpdump` (except a documented capture recipe), `wifite`, `beef` |

The classification lives in code (`wmscore/kali/policy.py`) and is **tested**:
a registry test asserts no tool outside class 1–2 can be executed by any code
path (§7).

### The four tools worth integrating first

| Tool | Ships in Kali | Structured output | What it adds to *our* report | Class |
|:--|:--:|:--|:--|:--:|
| **nmap** | ✅ | `-oX -` XML | port/service/version truth as **evidence** for existing `PORT-OPEN`, `BANNER-SERVER`; discovery for profiles | 🟢/🔵 |
| **sslscan** | ✅ | `--xml=-` | independent TLS verdict (protocols, ciphers, cert chain) → upgrades `TLS-*` to `certain` | 🟢 |
| **testssl.sh** | ✅ | `--jsonfile` | deepest TLS/cert analysis available offline; used only to corroborate, never to invent findings | 🟢 |
| **whatweb** | ✅ | `--log-json` | tech fingerprint (server, framework, CMS) → feeds `confidence.fingerprint()` and the report header | 🔵 |
| **openssl** | ✅ (always) | text (parseable) | zero-dependency fallback when the above are missing | 🟢 |

Explicitly **not** integrated even though people will ask: `nikto` (throws
thousands of requests, flags things it cannot prove), `nuclei` (payload
templates), `gobuster/ffuf` (brute force — our `pathfinder` is a fixed,
auditable list), `wpscan` (credential attacks), `sqlmap` (exploitation).

---

## 3. Architecture: the `kali/` adapter package

```
wmscore/kali/
├── __init__.py        # registry + public API: available_tools(), run_tool()
├── policy.py          # class table, allow-listed argv, tier gate, refusal log
├── exec.py            # safe runner: argv-only (no shell), timeout, output cap,
│                      #   env scrub, per-tool working dir, command echo
├── parsers/
│   ├── nmap_xml.py    # -oX  → hosts/ports/services (+ script output)
│   ├── sslscan_xml.py # --xml= → protocols, ciphers, cert
│   ├── testssl_json.py# --jsonfile → graded TLS findings
│   ├── whatweb_json.py# --log-json → technologies
│   └── openssl_txt.py # s_client text → cert/protocol fallback
├── tools/
│   ├── nmap_ports.py  # wraps nmap + parser → PORT-*/BANNER-* evidence
│   ├── tls_scan.py    # sslscan/testssl/openssl waterfall → TLS-* corroboration
│   ├── web_tech.py    # whatweb → tech fingerprint
│   └── discovery.py   # nmap -sn / --script=http-headers → batch targets
└── report.py          # "Kali cross-check" section for TEXT/HTML/MD
```

**Invariants (non-negotiable, each one a test):**

1. `exec.run()` takes a **list**, never a string. `shell=False` always.
2. Every tool has a **frozen argv allow-list** in `policy.py`. Operator input
   can only select a *profile name* (`quick`, `standard`, `deep`) — never
   append raw flags. `--kali-args` exists only for class-3 documented verifier
   commands in docs, never in the scanner.
3. Hard **timeout per tool** (default 180 s, `--kali-timeout`) and **output cap**
   (8 MiB) — a tool that hangs or floods becomes a warning, like any module.
4. **Evidence retention:** raw tool output is saved to
   `<evidence>/kali/<tool>/<timestamp>.{xml,json}` and referenced by
   `finding.evidence_id`, so a reviewer can see exactly what nmap said.
5. **Never invent findings.** A Kali tool may only:
   (a) *corroborate* an existing finding → confidence ↑, evidence appended;
   (b) *create* a finding from a class-1 fact with a **fixed mapping table**
   (`nmap` open port → `PORT-OPEN`, `sslscan` TLSv1.0 → `TLS-NEGOTIATED-OLD`);
   (c) *enrich* the report header (tech, hostnames) without a finding.
6. **Refusal log** — every tool that was not run, and why (missing, tier gate,
   not in allow-list), appears in `report.kali.skipped[]`. Silence is not
   acceptable: the operator must know what was *not* checked.

---

## 4. CLI surface (additive, v2-compatible)

```text
--kali                  enable class-1 corroborators (tier A)
--kali-profile NAME     quick | standard | deep      (default: standard)
--kali-tools LIST       subset: nmap,sslscan,testssl,whatweb,openssl
--kali-timeout S        per-tool timeout (default 180)
--kali-keep-raw         keep raw XML/JSON in --evidence dir (default: keep, if --evidence set)
--no-kali               ignore any profile setting / kill switch
--list-kali             print the tool registry: class, tier, installed?, argv
```

Example `--list-kali` output (the audit surface):

```text
  CLASS  TIER  INSTALLED  TOOL        ADDED BY
  🟢 1   A     yes        nmap        port/service evidence for PORT-*/BANNER-*
  🟢 1   A     yes        sslscan     TLS corroboration (protocols, ciphers, cert)
  🟢 1   A     no         testssl.sh  deep TLS corroboration          (apt install testssl.sh)
  🔵 2   B     yes        whatweb     technology fingerprint            (needs --active)
  🔴 4   —     —          sqlmap      REFUSED: exploitation, never executed
```

Profiles map to **frozen argv**, not free text:

```python
# wmscore/kali/policy.py (illustrative)
TOOLS = {
    "nmap": Tool(
        klass=1, tier="A",
        argv={
            "quick":    ["-Pn", "-T3", "--top-ports", "20", "-oX", "-"],
            "standard": ["-Pn", "-T3", "-sV", "--version-light",
                         "--top-ports", "100", "-oX", "-"],
            "deep":     ["-Pn", "-T2", "-sV", "--top-ports", "1000", "-oX", "-"],
        },
        parser="nmap_xml", timeout=180, produces={"PORT-OPEN", "BANNER-SERVER"},
    ),
    ...
}
```

Note `-T3`/`-T2`, `-Pn`, `--top-ports` — the argv is chosen to be **gentle**,
because this tool is used on production. `-T4/-T5` and `-sU` (UDP) are
deliberately absent: they are the two classic ways a "safe" scan takes a
service down.

---

## 5. Data flow: from tool to finding

```
   ┌──────────────┐   frozen argv     ┌──────────┐
   │ policy.py    │──────────────────▶│ exec.py  │  shell=False, timeout,
   │ (class/tier) │                   │          │  cap, env scrub
   └──────────────┘                   └────┬─────┘
           │                               │ raw XML/JSON (saved to evidence/)
           │                               ▼
           │                        ┌──────────────┐
           │                        │ parsers/*    │  tool-specific → normal dict
           │                        └──────┬───────┘
           │                               ▼
           │                        ┌──────────────────────────┐
           └───────────────────────▶│ reconcile.py             │
                                    │  existing finding?       │
                                    │   yes → corroborate      │
                                    │   no  → fixed mapping    │
                                    └──────┬───────────────────┘
                                           ▼
                             findings + confidence + evidence_id
                                           ▼
                        dedupe → confidence.assign → baseline →
                        suppression → report (TEXT/JSON/HTML/CSV/MD/SARIF)
```

### Reconciliation rules (the only place that can change a verdict)

| Situation | Action | Confidence |
|:--|:--|:--|
| `PATH-EXPOSED` (ours) + `nmap` http-title on same path | append evidence, no change | `certain` (unchanged) |
| `PORT-OPEN` (ours, C) + `nmap` agreement | merge evidence, mark `[confirmed by nmap]` | → `certain` |
| Our portcheck says closed, `nmap` says open | **do not** flip the verdict; record a **disagreement** finding `KALI-DISAGREE-PORT` (info) | `tentative` — this is a *signal we were wrong*, and hiding it would be dishonest |
| `TLS-NEGOTIATED-OLD` (ours) + `sslscan` agreement | merge | → `certain` |
| `sslscan` alone reports a weak cipher we do not check | create `KALI-TLS-CIPHER-WEAK` **only** from the fixed mapping table | `firm` |
| `whatweb` identifies "WordPress 5.3" | enrich `report.kali.tech[]`; **no** CVE claims | — |
| tool not installed / refused | `report.kali.skipped[]` + warning | — |

**Disagreement findings are a feature, not a bug.** The fastest way to lose an
operator's trust is a scanner that quietly prefers its own answer.

---

## 6. Phased delivery

### 🥇 Phase K1 — Foundation (≈ 12 eng-days) → v2.1.0
| Step | Deliverable | Tests |
|:--|:--|:--|
| K1.1 | `kali/policy.py` registry + class/tier gate + refusal reasons | no class-4/5 tool is reachable from any public function |
| K1.2 | `kali/exec.py` (argv-only, timeout, cap, env scrub, echo of exact command) | fake tool that hangs / floods / exits 1 → warning, not crash |
| K1.3 | `parsers/nmap_xml.py` + `parsers/sslscan_xml.py` | golden XML fixtures committed under `tests/fixtures/kali/` |
| K1.4 | `tools/nmap_ports.py` + `tools/tls_scan.py` with the waterfall (`sslscan` → `testssl.sh` → `openssl`) | mock-tool harness, no network |
| K1.5 | `--kali`, `--kali-profile`, `--list-kali`; `report.kali` block | CLI tests + schema update (`report-v2.json` → additive) |
| K1.6 | Evidence: raw XML saved beside bundles, `evidence_id` wired | bundle contains `kali/nmap-…xml` reference |
| K1.7 | Docs: `docs/KALI.md` (why, what, what-not), README section | link/anchor check |

**Exit criteria:** on a Kali box, `--kali` upgrades `PORT-OPEN` and `TLS-*`
findings to `certain` with nmap/sslscan evidence, and the report states exactly
which tools ran and which were skipped.

### 🥈 Phase K2 — Discipline & discovery (≈ 10 eng-days) → v2.1.x
* `kali/reconcile.py` with the disagreement findings (`KALI-DISAGREE-*`).
* Class-2 discovery: `nmap -sn` / `nmap --script=http-headers` → **proposed**
  targets, never auto-scanned: `--kali-discover` writes `discovered.txt` for
  the operator to review and pass to `--targets-file`.
* `whatweb` tech fingerprint → report header + `confidence.fingerprint()`.
* Scope guard on *discovered* hosts (already built in v2: `Scope.check`),
  including a hard cap (`--kali-max-hosts 32`) so a `/16` cannot be swept by
  accident.

### 🥉 Phase K3 — Proof-of-absence (≈ 8 eng-days) → v2.2.0
* **The real prize:** use nmap/sslscan to prove the *negative*. Today
  "no dangerous ports" is what our own sweep saw; with nmap in `standard`
  profile we can say **"PORT-SWEEP-VERIFIED: nmap found no additional open TCP
  ports among the top 1000"** with the XML attached. That turns a weak claim
  into a defensible one — and it is the single most requested feature in any
  audit ("how do you know?").
* `testssl.sh` grading mapped to a fixed table, `--kali-deep` only (it is slow
  and chatty).
* `report.replay` gains a per-tool `KALI-REPLAY` recipe so the operator can
  re-run exactly what we ran.

**Total: ≈ 30 eng-days** across v2.1 → v2.2. Every phase is independently
shippable; K1 alone is a complete, honest feature.

---

## 7. Testing & CI

| Layer | How |
|:--|:--|
| 🧪 **Parsers** | committed golden fixtures (`tests/fixtures/kali/nmap-*.xml` etc.) — parsers never touch the network in tests |
| 🧪 **Policy** | table-driven test: for every tool, assert `klass in (1,2)` is executable and `klass in (4,5)` raises `RefusedTool`; assert no `shell=True` anywhere (`grep` as a test) |
| 🧪 **exec.py** | fake binaries in `tests/fixtures/kali/bin/` that sleep, flood, and exit non-zero |
| 🧪 **Reconcile** | pure-function tests for corroborate / create / disagree / skip |
| 🤖 **CI** | new job `kali-integration` on `ubuntu-24.04`: `apt install nmap`; parser tests use fixtures (no scanning of the internet, **ever**); a *local* `nmap` run against the mock server on port 8080 to prove end-to-end plumbing |
| 🤖 **Kali-specific** | optional `kali` matrix entry only if a `kali-linux` runner image is available; otherwise document manual verification in `docs/KALI.md` |

CI must never scan a public host. The existing `v2-contract` job style applies:
if a parser fixture stops matching, the build fails with a readable annotation.

---

## 8. Safety, legal and the not-doing list

**Promises that stay true** (they are why this tool is allowed on production):

1. 🛑 **No exploitation, ever.** No class 4/5 tool exists in the registry, so
   it cannot be enabled by a flag, a profile, a plugin or a config typo.
2. 📖 **Command transparency.** `--verbose` and the report echo the *exact*
   argv of every tool. "Trust us" is not evidence.
3. 🔒 **Scope first.** Kali runs only after `Scope.require()` passes for the
   target; discovery results are *proposals*, never auto-scanned.
4. ⏱️ **Gentle defaults.** `-T2/-T3`, no UDP, no `--script vuln`, capped hosts,
   rate-limited.
5. 🧾 **Honest silence.** Every skipped tool is listed with the apt command
   that would enable it.
6. ⚖️ Authorized testing only — unchanged; `--kali` does not bypass the
   authorization gate.

**Not doing (and why):**

| Rejected | Reason |
|:--|:--|
| `nikto` / `nuclei` / `wapiti` as backends | they are vulnerability scanners: thousands of payload requests, findings they cannot prove, a completely different legal footing. If an operator wants them, `docs/KALI.md` documents the *manual* workflow. |
| `gobuster` / `ffuf` / `dirsearch` | brute force. Our `pathfinder` list is fixed, auditable and tier-B gated. |
| `wpscan` / `joomscan` credential attacks | credential attacks are out of scope by charter. |
| `sqlmap` / `msf` / `hydra` | exploitation. |
| Parsing free-text tool output with regex as the *primary* path | fragile and unauditable; we use `-oX`/`--xml`/`--json` or we do not integrate the tool. |
| Running Kali tools as tier A by default | a scanner that suddenly shells out to nmap without being asked is a scanner people stop trusting. `--kali` is explicit. |

---

## 9. Dependencies & packaging

| Concern | Plan |
|:--|:--|
| 📦 `install.sh` | detects `nmap sslscan testssl.sh whatweb`; prints one line each; **never** installs silently. New `--with-kali` flag to opt in (`apt-get install nmap sslscan whatweb`). |
| 🐳 Docker | a `kali` image variant (`FROM kalilinux/kali-rolling` + our tree) so CI and users get the tools without touching their host. |
| 🧩 Plugin system (roadmap F) | Kali adapters become the *reference implementation* of the plugin API: a plugin declares `klass`, `tier`, `argv`, `parser`. |
| 📄 Schemas | `report-v2.json` gains an optional `kali` object: `{tools: [], skipped: [], disagreements: [], raw_dir}`. Additive, v2 clients unaffected. |
| 📖 Docs | `docs/KALI.md` — the map above, the manual-verification recipes for class 3, and a "which tool for which question" table. |

---

## 10. Definition of done (v2.1.0 K1)

- [ ] `--list-kali` prints class, tier, install state and the exact argv per profile.
- [ ] `--kali` on a Kali box upgrades `PORT-OPEN` and `TLS-*` findings to `certain`, with nmap/sslscan XML attached to evidence.
- [ ] A machine **without** any Kali tool produces a byte-identical report to v2.0.0, plus a `kali.skipped[]` list explaining what was missing.
- [ ] `grep -r "shell=True" wmscore/` returns nothing, and a test enforces it.
- [ ] No class-4/5 tool name appears in any executable path (registry test).
- [ ] `report.kali.disagreements` is non-empty when our engine and nmap disagree — and the operator can see both answers.
- [ ] Fixtures + tests: parsers, policy, exec, reconcile (target: +35 tests, no network).
- [ ] `docs/KALI.md` + README section; CI `kali-integration` job green.
- [ ] `python3 main.py --list-checks` unchanged; catalogue gains `KALI-*` ids with `tier` and `module: kali`; `make catalogue --check` passes.

---

## 11. Open decisions (need your call)

1. **Default stance** — `--kali` opt-in (my recommendation, keeps v2.0.0
   behaviour byte-identical) or auto-detect and run when tools exist?
2. **First release** — ship K1 alone as **v2.1.0**, or bundle K1+K2?
3. **Discovery cap** — 32 hosts default for `nmap -sn`, or 256?
4. **testssl.sh** — include (slow, ~90 s, very verbose) or keep it as a
   documented manual verifier?
5. **Package name** — `--kali` vs `--kali-tools` vs a neutral `--third-party`
   (so non-Kali distros are not second-class citizens)?

---

## 12. ✅ What actually shipped (v2.1.0)

All three phases landed in one release. The plan above is left intact as the
design record; this section is the audit of what exists in the tree.

| Planned | Shipped as | Notes |
|:--|:--|:--|
| K1.1 policy | `wmscore/kali/policy.py` | classes 1–5; 6 executable tools, 10 refused; frozen argv for `quick`/`standard`/`deep` |
| K1.2 exec | `wmscore/kali/exec.py` | argv-only, `shell=False`, scrubbed env, hard timeout, **8 MiB cap enforced at the pipe** (a flooding tool is killed, not buffered), raw output retention, URL credentials stripped |
| K1.3 parsers | `wmscore/kali/parsers.py` | nmap XML, sslscan XML, testssl JSON, whatweb JSON, openssl text — all pure functions, fixtures in `tests/fixtures/kali/` |
| K1.4 tools | `execute()` / `merge()` | nmap + TLS waterfall (sslscan → testssl.sh → openssl) with engine precedence |
| K1.5 CLI | `--kali`, `--kali-profile`, `--kali-tools`, `--kali-timeout`, `--list-kali`, `--no-kali` | `report.kali` block + `corroboration` + per-report disclosure sentence |
| K1.6 evidence | `<evidence>/kali/<tool>-<ts>.xml` | referenced from `report.kali.tools[].raw` |
| K1.7 docs | `docs/KALI.md`, README section, this file | |
| K2 reconcile | `wmscore/kali/reconcile.py` | corroborate / create-from-table / enrich / **disagree** (`kali.disagreements[]` + `DISAGREEMENTS` block) |
| K2 discovery | `--kali-discover`, `--kali-max-hosts` | writes `kali-discovered.txt` as proposals; **never auto-scans** |
| K2 whatweb | `KALI-TECH-DETECTED` | info only, no CVE claims |
| K3 proof-of-absence | nmap evidence on `PORT-OPEN`/`BANNER-*` | a port nmap confirms open is `certain`, with nmap's argv + raw XML attached |
| K3 testssl | `--kali-profile deep` | grade recorded in `kali.tech.tls_grade` |

**Tests:** `tests/test_kali.py` — 61 tests (policy table, parser fixtures,
exec with fake hanging/flooding/failing tools, reconcile, end-to-end with fake
nmap/sslscan), plus a CI job `kali-integration` that installs a real nmap and
scans **only** the local mock server.

**Deliberate deviations from the plan**

1. **`whatweb` and `nmap -sn` are class 2 (tier B)** and therefore need
   `--kali-discover`, not merely `--active`. Discovery touches hosts you did not
   type, so it gets its own explicit flag.
2. **No `--kali-args`.** The plan offered it for class-3 verifiers; it was cut
   because any free-text flag channel defeats the frozen-argv guarantee. Manual
   verifiers live in `docs/KALI.md` as copy-paste recipes instead.
3. **TLS tools are skipped on plain-HTTP targets** with a stated reason rather
   than producing three engine errors that look like integration bugs.
4. **`corroboration` is `partial` when a Kali tool ran but corroborated
   nothing** — the report is no longer single-engine at that point, and saying
   otherwise would understate the work done.
5. **The clue that came out of testing:** `subprocess.run(capture_output=True)`
   buffers a flooding tool before any cap can apply, so `exec` streams both
   pipes through threads and kills the child at 8 MiB. That was a real
   vulnerability in the first implementation, caught by a test.
