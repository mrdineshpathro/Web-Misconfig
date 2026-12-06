# Legal disclaimer and rules of engagement

**Read this before your first scan.**

## 1. Scope of permitted use

WebMisconfigurationScanner exists to help people verify the configuration of
systems they are responsible for. It may be used only when **all** of the
following are true:

* you own the target system, **or** you hold written permission from someone
  who does (a signed scope document, a pentest contract, a bug-bounty policy
  that lists the host);
* the target appears in that authorisation (a wildcard for `example.com` does
  not automatically cover `example.net`);
* your testing does not violate the hosting provider's acceptable-use policy.

If you are unsure whether you are authorised — **you are not authorised**.

## 2. What the tool does (and does not do)

The scanner performs only **non-destructive, read-only** operations:

* ordinary HTTP `GET`/`HEAD`/`OPTIONS` requests, exactly like a browser or a
  search-engine crawler;
* TCP connection attempts to a fixed list of common ports to see whether they
  accept connections;
* TLS handshakes, including deliberately downgraded ones (TLS 1.0/1.1) to see
  whether the server still accepts them;
* analysis of status codes, response headers and small parts of response
  bodies (it never downloads a whole backup file — only enough bytes to
  recognise the file type).

It does **not**:

* exploit anything, brute-force credentials, or perform injection;
* modify, delete or upload anything;
* attack third parties, spoof source addresses or hide its traffic;
* collect credentials, personal data or customer records.

Note that even "harmless" traffic can have side effects: requests appear in
logs, can trigger an IDS/IPS or a WAF alert, and can be throttled. High rates
are impolite — use `--rate-limit` on production systems, and prefer testing
during an agreed window.

## 3. Responsibilities of the operator

1. Keep the written authorisation, including the exact host names, ports and
   time window.
2. Respect the agreed rate limit and testing window.
3. Report findings through the agreed channel — never post them publicly.
4. Stop immediately if you cause any unexpected behaviour and notify the owner.
5. Treat all output (including generated reports) as confidential customer
   data and store it accordingly.

## 4. Liability

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHOR BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

The author (mrdineshpathro) does not authorise and is not responsible for any
use of this tool against systems without permission.

## 5. Legal references (non-exhaustive)

| Jurisdiction | Instrument | Note |
|---|---|---|
| United States | Computer Fraud and Abuse Act, 18 U.S.C. § 1030 | unauthorised access, even "just scanning" |
| European Union | Directive 2013/40/EU | illegal access to information systems |
| Germany | StGB § 202a / § 303a | data espionage, interference with data processing |
| United Kingdom | Computer Misuse Act 1990, s.1–3 | unauthorised access and modification |
| India | IT Act 2000, § 43 and § 66 | unauthorised access, damage |
| Australia | Criminal Code Act 1995, Part 10.7 | unauthorised access/modification |

This list is informational, not legal advice. Consult a lawyer for your
situation.

## 6. Acknowledgement

By running `install.sh` or `main.py` you confirm that you have read, understood
and accepted this document. The scanner enforces the acknowledgement
technically: no scan starts without an interactive `yes` or the
`--i-have-permission` flag.

---

## 🎚️ v2: safety tiers and scope enforcement

Every check declares a tier, and the tool enforces it:

| Tier | Gate | What it may do |
|:--:|:--|:--|
| 🟢 **A** | always on | `GET`/`HEAD`, header and small body-signature analysis |
| 🟡 **B** | `--active` | one extra request per target: `OPTIONS` method matrix (no bodies, no credentials), existence checks for paths listed in `robots.txt` |
| 🔴 **C** | `--authz-file` | reserved for future intrusive checks; **nothing in v2 ships in this tier** |

Nothing in any tier sends a request body, uses a non-idempotent method with
payload data, uploads, brute-forces, exploits or evades a WAF.

**Scope is enforced before every request.** The scanner builds an allow-list
from the target (plus `--scope` entries and any signed `--authz-file`), checks
each URL against it — including redirect hops and discovered subdomains — and
**refuses** anything outside it. Refusals are recorded in the report under
`scope.refused_requests`.

**Suppressions are not a place to hide risk.** A `.wms-suppress.yml` rule is
only honoured when it carries an id, a written reason and an expiry date.
Suppressed findings remain in the report with `suppressed: true`, the reason and
the ticket reference. Expired rules stop matching automatically and are listed
as warnings.

**Evidence bundles may contain response bodies.** `--evidence` writes what the
server returned, including HTML and set-cookie names (values are redacted).
Treat the output directory as confidential and keep it out of version control —
`evidence/` is in `.gitignore` for that reason.

**Operational limits.** Respect the target's capacity: keep `--rate-limit` sane,
use `--threads` conservatively, and prefer off-peak windows. A scanner that
takes a service down is indistinguishable from an attack from the operator's
side.

---

## 🔧 Third-party (Kali) tools — what they may and may not do

`--kali` lets the scanner invoke Kali's **read-only** tools to cross-check its
own findings. This does not change the charter: no exploitation, no brute
force, no payloads.

| Rule | Enforcement |
|:--|:--|
| Only class **1 (corroborator)** and **2 (discovery)** tools exist | registry in `wmscore/kali/policy.py`; a test asserts class 4/5 are unreachable |
| Arguments are **frozen** per profile — no operator-supplied flags | `policy.TOOLS[*].argv`; `--kali-args` deliberately does not exist |
| No shell is ever used | `subprocess.Popen(argv_list, shell=False)`; a test greps for `shell=True` |
| Gentle timings only | `-T3`/`-T2`, TCP only, no UDP, no `--script vuln/brute/exploit` |
| Authorised scope is re-checked before any tool runs | `execute(..., scope_check=...)` |
| A tool may not overrule our finding silently | disagreements are reported in `kali.disagreements[]` and printed in the report |
| Discovery never scans automatically | `nmap -sn` output becomes `kali-discovered.txt`, which **you** review and pass to `--targets-file` |
| Resource limits | hard per-tool timeout, 8 MiB output cap (child killed), scrubbed environment |

**Refused by design:** `sqlmap`, `hydra`, `metasploit`, `wpscan` (offensive) and
`responder`, `aircrack-ng` (host-level). They appear in `--list-kali` only so
that the refusal is visible and auditable.

Running third-party tools may create their own log entries on the target and
may interact with the target's rate limiting or WAF. That is your
responsibility, exactly as if you had typed the command: the report records the
precise argv of everything that ran.
