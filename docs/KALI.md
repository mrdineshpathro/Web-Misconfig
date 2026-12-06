# 🔧 Kali Linux tools inside the scanner

> **Short version:** the scanner can *cross-check* its own findings with Kali's
> read-only tools. It never exploits anything, never brute-forces, and refuses
> to run offensive tools even if you ask.

```bash
sudo ./install.sh --with-kali        # optional: nmap, sslscan, whatweb
python3 main.py --list-kali          # what can run, what is refused, and why
python3 main.py -u https://target --i-have-permission --kali
```

---

## 1. What each tool is allowed to do

| Tool | Class | Tier | Gate | What it contributes |
|:--|:--:|:--:|:--|:--|
| 🟢 **nmap** | 1 corroborator | A | `--kali` | Port/service truth as **evidence** for `PORT-OPEN`, `BANNER-SERVER`; can create `KALI-PORT-ADDITIONAL` from a fixed table |
| 🟢 **sslscan** | 1 corroborator | A | `--kali` | Protocols, ciphers, certificate facts → corroborates `TLS-*`, creates `KALI-TLS-OLD-PROTOCOL` / `KALI-TLS-CIPHER-WEAK` |
| 🟢 **openssl** | 1 corroborator | A | `--kali` | Always-available fallback: negotiated protocol + verification result |
| 🟢 **testssl.sh** | 1 corroborator | A | `--kali --kali-profile deep` | Deep TLS/cert analysis + overall grade (slow, ~90 s) |
| 🔵 **whatweb** | 2 discovery | B | `--kali --kali-discover` | Technology fingerprint (`KALI-TECH-DETECTED`, info only) |
| 🔵 **nmap -sn** | 2 discovery | B | `--kali --kali-discover` | Proposes hosts **for you to approve** — never scans them |
| 🟡 `nikto`, `nuclei`, `gobuster`, `ffuf` | 3 verifier | — | manual only | Documented recipes below; not executed by the scanner |
| 🔴 `sqlmap`, `hydra`, `wpscan`, `msf` | 4 offensive | — | **never** | Zero argv defined; refused by policy and by test |
| ⚫ `responder`, `aircrack-ng` | 5 host-level | — | **never** | Same |

`--list-kali` prints this table live, including the **exact argv** for every
profile and the install command for anything missing.

---

## 2. The three rules that make this safe

**1. Frozen argv.** You choose a *profile* (`quick`/`standard`/`deep`); you
cannot append flags. `nmap` is always run as:

```text
nmap -Pn -T3 -sV --version-light --top-ports 100 -oX - <target>     # standard
```

No `-T4`, no `-T5`, no `-sU` (UDP), no `--script`. Those are the classic ways a
"safe" scan takes a production service down, so they do not exist here. A unit
test fails the build if any of them ever appears in the registry.

**2. `shell=False`, always.** Commands are argv lists; there is no code path
that builds a shell string. A test greps the package for `shell=True` and fails.

**3. Scope is checked before the tool runs.** The v2 scope guard is consulted
again right before any Kali tool starts. A URL that is out of scope produces
`kali.errors = ["… outside the authorised scope"]` and no subprocess is spawned.

Additionally: hard timeout (`--kali-timeout`, default 180 s), 8 MiB output cap
enforced *at the pipe* (a flooding tool is killed, not buffered), scrubbed
environment (no `HTTPS_PROXY`, no `LD_PRELOAD`, no credentials), and URL
credentials are stripped before they reach a tool.

---

## 3. What happens to a finding

| Situation | Result |
|:--|:--|
| `PORT-OPEN` (our C module) + nmap agrees | evidence gains `[confirmed by nmap: …]`, confidence → `certain` |
| `TLS-NEGOTIATED-OLD` (our TLS module) + sslscan agrees | same |
| nmap sees a privileged port we missed | new `KALI-PORT-ADDITIONAL` (high/medium by port table) |
| sslscan finds RC4/3DES or TLS 1.0 | `KALI-TLS-CIPHER-WEAK` / `KALI-TLS-OLD-PROTOCOL` |
| **our sweep and nmap disagree** | `kali.disagreements[]` + a `DISAGREEMENTS` block in the TEXT report showing **both** answers. We never quietly prefer ours |
| whatweb identifies WordPress 5.3 | `KALI-TECH-DETECTED` — info only, **no CVE claims** |
| the tool is missing | `kali.skipped[]` with `apt install …`; the scan is unaffected |
| the target is plain HTTP | TLS corroborators are skipped with a clear reason, not an error |

### The honesty bit

Every report states how much of it was cross-checked:

```
Corroboration   : partial
DISCLAIMER
Partially cross-checked: some findings were independently confirmed by a
second engine (see the evidence text for 'confirmed by <tool>').
```

With no Kali tools installed the line reads **"Single-engine scan"** — because
that is the truth, and a scanner that hides it is not worth trusting.

---

## 4. Profiles

| Profile | Runs | Typical time | When |
|:--|:--|:--|:--|
| `quick` | openssl, sslscan | ~10 s | CI on every push |
| `standard` *(default)* | openssl, sslscan, nmap (top 100, `-sV --version-light`) | 30–60 s | the normal case |
| `deep` | + testssl.sh, nmap top 1000 | 3–5 min | pre-audit, off-peak |

```bash
python3 main.py -u https://target --i-have-permission --kali                     # standard
python3 main.py -u https://target --i-have-permission --kali --kali-profile deep
python3 main.py -u https://target --i-have-permission --kali --kali-tools nmap
python3 main.py -u https://target --i-have-permission --kali --evidence evidence/  # raw XML kept
```

Raw tool documents are saved to `<evidence>/kali/<tool>-<timestamp>.xml` and
referenced from `report.kali.tools[]`, so a reviewer can read exactly what the
tool said.

---

## 5. Manual verifiers (class 3) — by hand, on purpose

These are **not** integrated. You run them yourself, when you have decided it is
in scope, and you paste the output into the ticket:

```bash
# nikto — very loud, thousands of requests. Never against production.
nikto -h https://staging.example.com -Tuning 123bde -o nikto.txt

# nuclei — misconfiguration templates only, rate-limited, staging only.
nuclei -u https://staging.example.com -t http/misconfiguration/ -rl 20 -severity low,medium,high

# directory brute force — never on production; our pathfinder already covers
# a fixed, auditable list of ~45 paths.
ffuf -u https://staging.example.com/FUZZ -w /usr/share/wordlists/dirb/common.txt -rate 20
```

Why not integrated: they send payloads, they cannot prove most of what they
flag, and their legal footing is different from a header auditor's.

---

## 6. Troubleshooting

| Symptom | Meaning / fix |
|:--|:--|
| `kali[standard]: ran none` | no tools installed — `sudo ./install.sh --with-kali` |
| `kali: nmap not used - not installed (apt install nmap)` | expected, non-fatal |
| `kali disagreement: nmap found ports our sweep did not` | a real signal: your firewall may block our TCP connect but not nmap's SYN, or the port opened between probes. Re-run, then verify by hand |
| `kali: openssl: no output (exit 1)` | the target refused `s_client` (common with TLS 1.3-only or mTLS). Not fatal; sslscan usually fills the gap |
| `kali: … outside the authorised scope` | scope guard fired — add the host to `--scope` **and** your `--authz-file` |
| Tool runs but the report is unchanged | it corroborated nothing new; check `report.kali.tools[]` for `ok: true` and the raw file |
| `--kali` ignored | `--no-kali` (or a profile with `kali: false`) is set |

---

## 7. Extending it

Adding a tool means three things and one test:

1. an entry in `wmscore/kali/policy.py` with `klass` 1 or 2, frozen argv per
   profile, `produces`, and `package`;
2. a parser in `wmscore/kali/parsers.py` (pure function of a string — no
   network, no clock);
3. a reconciliation rule in `wmscore/kali/reconcile.py` using a **fixed mapping
   table**;
4. a fixture in `tests/fixtures/kali/` plus parser/reconcile tests.

Anything that needs `shell=True`, free-text flags, or an exploit is out of
scope by construction — the policy test will reject it.
