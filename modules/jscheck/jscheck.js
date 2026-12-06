#!/usr/bin/env node
/**
 * jscheck.js - exposed JavaScript source maps and hard-coded secrets
 * Part of WebMisconfigurationScanner by mrdineshpathro. AUTHORIZED TESTING ONLY.
 *
 * What it does (GET requests only, no execution of the fetched code):
 *   1. Looks for the usual entry bundles in the HTML.
 *   2. For each script, checks whether `<script>.map` is served (a source map
 *      that exposes the original, un-minified source code).
 *   3. Reads the sourceMappingURL comment inside a JS file and fetches that map
 *      too (including inline base64 data: URIs, which are flagged as info).
 *   4. Scans JavaScript text for high-confidence secret patterns (AWS keys,
 *      Google API keys, Stripe live keys, Slack tokens, JWTs, private keys,
 *      basic auth in URLs...) and reports the PATTERN plus a redacted sample.
 *
 * Secrets are always redacted before being written to the report: only the
 * first/last characters are shown, which is enough for an operator to triage
 * without creating a new leak in the report itself.
 *
 * Input : {"target":"https://example.com"} on stdin
 * Output: one JSON object on stdout
 *
 * Run: echo '{"target":"https://example.com"}' | node modules/jscheck/jscheck.js
 * Dependencies: Node.js >= 14, standard library only.
 */

'use strict';

const MAX_SCRIPT_BYTES = 8 * 1024 * 1024;   // bundles can be large
const MAX_SCRIPTS = 12;
const MAX_MAP_BYTES = 24 * 1024 * 1024;

// ---------------------------------------------------------------- utilities
function readStdin() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) return resolve('');
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => { if (data.length < 1e6) data += c; });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', () => resolve(''));
    // do not hang forever if stdin is never closed
    setTimeout(() => resolve(data), 3000).unref();
  });
}

function ctxFrom(raw, argv) {
  const out = { target: '', timeout: 10000, headers: {} };
  if (raw && raw.indexOf('{') !== -1) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        if (parsed.target) out.target = String(parsed.target);
        if (parsed.timeout) out.timeout = Math.min(120000, Math.max(1000, Number(parsed.timeout) * 1000));
      }
    } catch (_) {
      const m = raw.match(/"target"\s*:\s*"([^"]+)"/);
      if (m) out.target = m[1];
    }
  }
  if (!out.target && argv[2]) out.target = argv[2];
  if (!out.target) out.target = process.env.WMS_TARGET || '';
  return out;
}

async function get(url, timeout, { text = true } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'User-Agent': 'WebMisconfigScanner/1.0 (jscheck, authorized testing)',
        Accept: '*/*',
      },
    });
    const ctype = (res.headers.get('content-type') || '').toLowerCase();
    let body = '';
    if (text) {
      const buf = Buffer.from(await res.arrayBuffer());
      body = buf.slice(0, ctype.includes('map') || url.endsWith('.map') ? MAX_MAP_BYTES : MAX_SCRIPT_BYTES).toString('utf8');
    }
    return { ok: true, status: res.status, url: res.url || url, body, contentType: ctype };
  } catch (err) {
    return { ok: false, status: 0, url, body: '', error: err.name + ': ' + err.message };
  } finally {
    clearTimeout(timer);
  }
}

function redact(value) {
  const s = String(value);
  if (s.length <= 8) return s[0] + '***';
  return s.slice(0, 4) + '…' + s.slice(-4) + ` (len ${s.length})`;
}

function origin(url) {
  try {
    const u = new URL(url);
    return u.origin + '/';
  } catch (_) {
    return url;
  }
}

// ------------------------------------------------------------ secret patterns
// Deliberately conservative: each pattern needs enough entropy/length that a
// placeholder in a demo bundle is unlikely to match.
const SECRET_PATTERNS = [
  {
    id: 'SECRET-AWS-ACCESS-KEY',
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    title: 'AWS access key ID in client-side JavaScript',
    severity: 'critical',
    note: 'Read-only AWS keys can still enumerate S3 buckets and IAM policies.',
  },
  {
    id: 'SECRET-AWS-SECRET-KEY',
    regex: /aws_secret_access_key\s*[:=]\s*['"]([A-Za-z0-9/+=]{40})['"]/gi,
    title: 'AWS secret access key assigned in JavaScript',
    severity: 'critical',
    note: 'Grants full API access until rotated.',
  },
  {
    id: 'SECRET-GOOGLE-API-KEY',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    title: 'Google API key exposed',
    severity: 'high',
    note: 'Restrict the key by HTTP referrer and API in Google Cloud Console.',
  },
  {
    id: 'SECRET-STRIPE-LIVE',
    regex: /\b(sk|rk)_live_[0-9A-Za-z]{16,}\b/g,
    title: 'Stripe LIVE secret key exposed',
    severity: 'critical',
    note: 'Rotate immediately: this key can move money.',
  },
  {
    id: 'SECRET-STRIPE-PUBLISHABLE',
    regex: /\bpk_live_[0-9A-Za-z]{16,}\b/g,
    title: 'Stripe publishable (live) key in JavaScript',
    severity: 'info',
    note: 'Publishable keys are public by design; verify the account is the right one.',
  },
  {
    id: 'SECRET-SLACK-TOKEN',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    title: 'Slack token exposed',
    severity: 'critical',
    note: 'Revoke the token and audit the workspace for messages/webhooks it could reach.',
  },
  {
    id: 'SECRET-GITHUB-TOKEN',
    regex: /\bgh[pousr]_[0-9A-Za-z]{36,}\b/g,
    title: 'GitHub personal access token exposed',
    severity: 'critical',
    note: 'Revoke on github.com/settings/tokens and check the audit log.',
  },
  {
    id: 'SECRET-PRIVATE-KEY',
    regex: /-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    title: 'Private key embedded in client-side JavaScript',
    severity: 'critical',
    note: 'Regenerate the key pair; treat everything it protected as compromised.',
  },
  {
    id: 'SECRET-JWT',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    title: 'JSON Web Token hard-coded in JavaScript',
    severity: 'medium',
    note: 'Hard-coded JWTs often never expire; check alg=none acceptance too.',
  },
  {
    id: 'SECRET-BASIC-AUTH-URL',
    regex: /https?:\/\/[A-Za-z0-9._%+-]+:[^@/\s'"]{3,}@[A-Za-z0-9.-]+/g,
    title: 'Credentials embedded in a URL',
    severity: 'high',
    note: 'Use token-based auth and rotate the embedded password.',
  },
  {
    id: 'SECRET-FIREBASE-DB',
    regex: /https:\/\/[a-z0-9-]+\.firebaseio\.com/g,
    title: 'Firebase Realtime Database URL exposed',
    severity: 'low',
    note: 'Check your database rules: a public URL with open rules leaks all data.',
  },
  {
    id: 'SECRET-INTERNAL-HOST',
    regex: /https?:\/\/(?:[a-z0-9-]+\.)?(?:internal|intranet|corp|local)\.[a-z]{2,}[^\s'"`]*/gi,
    title: 'Internal hostname referenced from public JavaScript',
    severity: 'low',
    note: 'Remove internal references; they help an attacker map the network.',
  },
  {
    id: 'SECRET-API-KEY-GENERIC',
    regex: /\b(?:api[_-]?key|apikey|access[_-]?token|client[_-]?secret)\s*[:=]\s*['"]([A-Za-z0-9_\-]{24,})['"]/gi,
    title: 'Generic API key/secret assignment in JavaScript',
    severity: 'high',
    note: 'Move the secret to a backend; the browser bundle is fully public.',
  },
];

function scanSecrets(text, sourceUrl) {
  const hits = [];
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    let match;
    let count = 0;
    while ((match = pattern.regex.exec(text)) !== null && count < 3) {
      count += 1;
      const sample = match[1] && match[1].length < match[0].length ? match[1] : match[0];
      // Skip obvious placeholders commonly shipped in framework demo code.
      if (/^(x{4,}|0{6,}|example|your[_-]?key|placeholder|changeme)/i.test(sample)) continue;
      hits.push({
        id: pattern.id,
        title: pattern.title,
        severity: pattern.severity,
        category: 'javascript',
        url: sourceUrl,
        evidence: `pattern /${pattern.regex.source.slice(0, 48)}.../ matched ${redact(sample)}`,
        remediation: `Remove the secret from the bundle, move the call behind your backend, and rotate the credential. ${pattern.note}`,
        reference: 'https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password',
        cwe: 'CWE-798',
        cvss: pattern.severity === 'critical' ? 9.1 : pattern.severity === 'high' ? 7.5 : 5.3,
        module: 'jscheck',
      });
      if (match.index === pattern.regex.lastIndex) pattern.regex.lastIndex += 1;
    }
  }
  return hits;
}

// --------------------------------------------------------------- main logic
async function main() {
  const raw = await readStdin();
  const ctx = ctxFrom(raw, process.argv);
  if (!ctx.target) {
    process.stdout.write(JSON.stringify({
      module: 'jscheck', ok: false,
      error: 'no target supplied (pipe JSON on stdin or pass a URL argument)',
    }) + '\n');
    process.exit(2);
  }
  if (!/^https?:\/\//i.test(ctx.target)) {
    process.stdout.write(JSON.stringify({
      module: 'jscheck', ok: false, target: ctx.target,
      error: 'target must start with http:// or https://',
    }) + '\n');
    process.exit(2);
  }
  if (typeof fetch !== 'function') {
    process.stdout.write(JSON.stringify({
      module: 'jscheck', ok: false,
      error: 'Node.js 18+ required (global fetch is missing)',
    }) + '\n');
    process.exit(0);   // a missing runtime feature is not a scan failure
  }

  const base = ctx.target.replace(/\/+$/, '') + '/';
  const findings = [];
  const data = { scripts: [], maps: [], secret_hits: 0 };
  const inspectedMaps = new Set();   // avoid reporting the same map twice

  // 1. index page -> script srcs
  const page = await get(base, ctx.timeout);
  if (!page.ok) {
    process.stdout.write(JSON.stringify({
      module: 'jscheck', ok: false, target: base,
      error: 'could not fetch target: ' + (page.error || 'status ' + page.status),
    }) + '\n');
    return;
  }

  const scriptUrls = new Set();
  const rx = /<script[^>]+src=["']([^"']+\.js[^"']*)["']/gi;
  let m;
  while ((m = rx.exec(page.body)) !== null && scriptUrls.size < MAX_SCRIPTS) {
    try {
      const abs = new URL(m[1], page.url || base).href;
      if (abs.startsWith('http')) scriptUrls.add(abs);
    } catch (_) { /* ignore malformed src */ }
  }
  // Conventional bundle names as a fallback when the HTML has no <script src>.
  for (const guess of ['js/app.js', 'static/js/main.js', 'assets/index.js', 'main.js', 'app.js']) {
    if (scriptUrls.size >= MAX_SCRIPTS) break;
    scriptUrls.add(new URL(guess, base).href);
  }

  // 2. per-script analysis
  for (const scriptUrl of scriptUrls) {
    const js = await get(scriptUrl, ctx.timeout);
    if (!js.ok || js.status !== 200 || js.body.length < 64) continue;
    if (!/javascript|ecmascript|text\/plain|octet-stream/.test(js.contentType) && !/\.js($|\?)/.test(scriptUrl)) {
      continue;   // a 200 HTML "not found" page is not a script
    }
    data.scripts.push({ url: scriptUrl, bytes: js.body.length });

    // 2a. sourceMappingURL comment (data URI or file)
    const smMatch = js.body.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/);
    if (smMatch) {
      const ref = smMatch[1];
      if (ref.startsWith('data:')) {
        findings.push({
          id: 'JSMAP-INLINE', title: 'Inline base64 source map shipped to browsers',
          severity: 'info', category: 'javascript', url: scriptUrl,
          evidence: 'sourceMappingURL=data:application/json;base64,... found in the bundle',
          remediation: 'Strip source maps from production builds (devtool=false in webpack) '
                     + 'or host them privately and require authentication.',
          reference: 'https://webpack.js.org/configuration/devtool/',
          cwe: 'CWE-540', cvss: 3.7, module: 'jscheck',
        });
      } else {
        const mapUrl = new URL(ref, scriptUrl).href;
        await inspectMap(mapUrl, scriptUrl, findings, data, ctx);
      }
    }

    // 2b. the conventional map next to the file (only if not seen yet)
    if (!inspectedMaps.has(scriptUrl + '.map')) {
      await inspectMap(scriptUrl + '.map', scriptUrl, findings, data, ctx, true);
    }

    // 2c. secrets
    const hits = scanSecrets(js.body, scriptUrl);
    if (hits.length) {
      data.secret_hits += hits.length;
      findings.push(...hits);
    }
  }

  process.stdout.write(JSON.stringify({
    module: 'jscheck',
    ok: true,
    target: base,
    data,
    findings,
  }) + '\n');
}

async function inspectMap(mapUrl, scriptUrl, findings, data, ctx, isGuess = false) {
  if (data.maps.some((m) => m.url === mapUrl)) return;
  const mapRes = await get(mapUrl, ctx.timeout);
  if (!mapRes.ok || mapRes.status !== 200 || mapRes.body.length < 32) return;
  const head = mapRes.body.slice(0, 200).trim();
  if (!head.startsWith('{') && !head.startsWith(')]}\'')) return;   // not a source map
  let parsed = null;
  try {
    parsed = JSON.parse(head.startsWith(")]}'") ? mapRes.body.slice(head.indexOf('\n') + 1) : mapRes.body);
  } catch (_) { /* truncated or huge map: fall back to a heuristic */ }
  const sources = parsed && Array.isArray(parsed.sources) ? parsed.sources : [];
  if (!parsed && !/"sources"\s*:/.test(mapRes.body.slice(0, 4096))) return;

  const interesting = sources.filter((s) => /\.(ts|tsx|jsx|vue|svelte|scss|coffee)$/i.test(s)).slice(0, 5);
  if (data.maps.some((m) => m.url === mapUrl)) return;
  data.maps.push({ url: mapUrl, script: scriptUrl, sources: sources.length,
                   discovered_via: isGuess ? 'conventional .map path' : 'sourceMappingURL' });

  findings.push({
    id: 'JSMAP-EXPOSED',
    title: 'JavaScript source map is publicly accessible',
    severity: 'medium',
    category: 'javascript',
    url: mapUrl,
    evidence: `HTTP 200 source map (${mapRes.body.length} bytes, ${sources.length} sources)` +
      (interesting.length ? `, e.g. ${interesting.slice(0, 3).join(', ')}` : ''),
    remediation: 'Publish maps only to your error-tracking backend (Sentry upload) and keep '
      + 'them out of the web root, or gate them behind authentication. Source maps reveal '
      + 'original code comments, internal API paths and sometimes secrets.',
    reference: 'https://web.dev/articles/source-maps',
    cwe: 'CWE-540',
    cvss: 5.3,
    module: 'jscheck',
  });

  if (sources.length > 200) {
    findings.push({
      id: 'JSMAP-LARGE-SURFACE',
      title: 'Source map exposes a large number of source files',
      severity: 'low',
      category: 'javascript',
      url: mapUrl,
      evidence: `${sources.length} source entries`,
      remediation: 'Same as above; the bigger the map, the more design detail leaks.',
      cwe: 'CWE-540', cvss: 3.7, module: 'jscheck',
    });
  }
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({
    module: 'jscheck', ok: false, error: 'internal error: ' + err.message,
  }) + '\n');
  process.exit(0);
});
