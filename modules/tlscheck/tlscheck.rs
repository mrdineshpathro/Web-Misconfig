// tlscheck.rs - TLS / certificate configuration checker for WebMisconfigurationScanner
// by mrdineshpathro. AUTHORIZED TESTING ONLY.
//
// Build (no external crates, works offline):
//     rustc -O -o build/tlscheck modules/tlscheck/tlscheck.rs
//   or
//     cd modules/tlscheck && cargo build --release
//
// Strategy: zero dependencies. The tool sends a hand-written TLS ClientHello
// per protocol version and parses the ServerHello / Certificate / Alert
// records from the raw byte stream. Enough to know:
//        * which protocol versions the server accepts (TLS1.0/1.1/1.2/1.3)
//        * the certificate validity window, SANs and public key bits
//        * self-signed certificates, signature algorithm and key strength
//
// Because no crate is used, `cargo build --release` works completely offline,
// which matters on a fresh Kali box without crates.io access.
//
// Input  (stdin JSON or argv[1] URL): {"target":"https://example.com","timeout":10}
// Output (stdout)                   : one JSON object with findings.
//
// Nothing here exploits anything: it is a TLS handshake and a byte parser.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- tiny JSON
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());  
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 => out.push('.'),
            c => out.push(c),
        }
    }
    out
}

/// Extract a string field from a flat JSON object ("key":"value").
fn json_field(input: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let pos = input.find(&needle)?;
    let rest = &input[pos + needle.len()..];
    let colon = rest.find(':')?;
    let rest = &rest[colon + 1..];
    let rest = rest.trim_start();
    if rest.starts_with('"') {
        let body = &rest[1..];
        let end = body.find('"')?;
        Some(body[..end].to_string())
    } else {
        let end = rest.find(|c| c == ',' || c == '}').unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

// ------------------------------------------------------------- argument side
struct Target {
    host: String,
    port: u16,
}

fn parse_target(url: &str) -> Option<Target> {
    let (scheme, rest) = match url.find("://") {
        Some(i) => (&url[..i], &url[i + 3..]),
        None => ("https", url),
    };
    let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let (host, port) = if rest.starts_with('[') {
        // [::1]:443
        let end = rest.find(']')?;
        let host = rest[1..end].to_string();
        let port = if rest.len() > end + 2 && rest.as_bytes()[end + 1] == b':' {
            rest[end + 2..].parse().ok()?
        } else if scheme == "https" { 443 } else { 80 };
        (host, port)
    } else if let Some(i) = rest.rfind(':') {
        (rest[..i].to_string(), rest[i + 1..].parse().ok()?)
    } else if scheme == "https" {
        (rest.to_string(), 443)
    } else {
        (rest.to_string(), 80)
    };
    Some(Target { host, port })
}

// ---------------------------------------------------------- TLS wire formats
/// Build a ClientHello advertising only `version` (0x0301 / 0x0302 / 0x0303).
/// SNI is included for virtual hosting.
fn client_hello(host: &str, version: u16) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();

    // legacy_version: advertise the version we are probing so that servers
    // which refuse TLS 1.0/1.1 answer with an alert instead of silently
    // negotiating something newer.
    let legacy = if version < 0x0303 { version } else { 0x0303 };
    body.push((legacy >> 8) as u8);
    body.push((legacy & 0xff) as u8);
    // random (32 bytes) - zeros are acceptable to every server
    body.extend_from_slice(&[0x11u8; 32]);
    // empty session id
    body.push(0x00);
    // cipher suites: a common, modern-ish set (RSA, ECDHE-RSA, ECDHE-ECDSA, AES-GCM, CHACHA)
    let suites: [u16; 11] = [0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9,
                             0x009c, 0x009d, 0x002f, 0x0035, 0x000a];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites.iter() {
        body.extend_from_slice(&s.to_be_bytes());
    }
    // compression: null only
    body.push(0x01);
    body.push(0x00);

    // extensions
    let mut ext: Vec<u8> = Vec::new();

    // SNI
    if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
        let h = host.as_bytes();
        let list_len = h.len() as u16 + 3;
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(list_len + 2).to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00); // host_name
        ext.extend_from_slice(&(h.len() as u16).to_be_bytes());
        ext.extend_from_slice(h);
    }

    if version < 0x0303 {
        // renegotiation_info (safe), then supported_versions listing old ones
        ext.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
        // signature_algorithms for TLS1.2-capable servers
        let sigs: [u16; 6] = [0x0401, 0x0501, 0x0601, 0x0403, 0x0804, 0x0805];
        ext.extend_from_slice(&0x000du16.to_be_bytes());
        ext.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
        for s in sigs.iter() {
            ext.extend_from_slice(&s.to_be_bytes());
        }
    } else {
        // TLS 1.3 client shape: supported_versions, signature_algorithms, groups
        ext.extend_from_slice(&0x002bu16.to_be_bytes());
        ext.extend_from_slice(&3u16.to_be_bytes());
        ext.push(0x02);
        ext.extend_from_slice(&0x0304u16.to_be_bytes());

        let sigs: [u16; 8] = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501];
        ext.extend_from_slice(&0x000du16.to_be_bytes());
        ext.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
        for s in sigs.iter() {
            ext.extend_from_slice(&s.to_be_bytes());
        }

        // supported_groups: x25519, secp256r1, secp384r1
        let groups: [u16; 3] = [0x001d, 0x0017, 0x0018];
        ext.extend_from_slice(&0x000au16.to_be_bytes());
        ext.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups.iter() {
            ext.extend_from_slice(&g.to_be_bytes());
        }

        // key_share for x25519 (32 zero bytes: accepted to learn the group)
        ext.extend_from_slice(&0x0033u16.to_be_bytes());
        ext.extend_from_slice(&40u16.to_be_bytes());
        ext.extend_from_slice(&36u16.to_be_bytes());
        ext.extend_from_slice(&0x001du16.to_be_bytes());
        ext.extend_from_slice(&32u16.to_be_bytes());
        ext.extend_from_slice(&[0u8; 32]);

        // renegotiation_info
        ext.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    }

    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs: Vec<u8> = Vec::new();
    hs.push(0x01); // ClientHello
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec: Vec<u8> = Vec::new();
    rec.push(0x16); // handshake
    rec.push(0x03);
    rec.push(0x01); // legacy record version (TLS 1.0) as required by RFC 8446
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[derive(Default, Debug)]
struct ProbeResult {
    accepted: bool,
    negotiated: Option<u16>,
    alert: Option<u8>,
    /// (not_before, not_after) as unix seconds, SANs, self_signed guess, key bits
    cert: Option<CertInfo>,
    error: Option<String>,
}

#[derive(Default, Debug, Clone)]
struct CertInfo {
    not_before: i64,
    not_after: i64,
    sans: Vec<String>,
    subject_key_bits: usize,
    sig_alg: String,
    self_signed: bool,
}

fn probe(host: &str, port: u16, version: u16, timeout: Duration) -> ProbeResult {
    let mut res = ProbeResult::default();
    let addrs = match (host, port).to_socket_addrs() {
        Ok(a) => a.collect::<Vec<_>>(),
        Err(e) => {
            res.error = Some(format!("dns: {}", e));
            return res;
        }
    };
    let mut stream = None;
    for a in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&a, timeout) {
            stream = Some(s);
            break;
        }
    }
    let mut stream = match stream {
        Some(s) => s,
        None => {
            res.error = Some("tcp connect failed".to_string());
            return res;
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    if stream.write_all(&client_hello(host, version)).is_err() {
        res.error = Some("write ClientHello failed".to_string());
        return res;
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    // Read a few records: ServerHello, Certificate, maybe an Alert.
    for _ in 0..8 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                // Stop once we have the certificate or an alert.
                if buf.len() > 5 {
                    let ctype = buf[0];
                    if ctype == 0x15 {
                        break;
                    }
                    if ctype == 0x16 && buf.len() > 1200 {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    parse_records(&buf, &mut res);
    res
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    if i + 1 < b.len() {
        Some(((b[i] as u16) << 8) | b[i + 1] as u16)
    } else {
        None
    }
}

fn u24_at(b: &[u8], i: usize) -> Option<usize> {
    if i + 2 < b.len() {
        Some(((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize)
    } else {
        None
    }
}

fn parse_records(buf: &[u8], res: &mut ProbeResult) {
    let mut i = 0usize;
    while i + 5 <= buf.len() {
        let ctype = buf[i];
        let len = u16_at(buf, i + 3).unwrap_or(0) as usize;
        let body_start = i + 5;
        if body_start + len > buf.len() {
            break;
        }
        let body = &buf[body_start..body_start + len];
        match ctype {
            0x15 => {
                // Alert record: level(1) description(1) -> or 2-byte body
                if !body.is_empty() {
                    res.alert = Some(*body.last().unwrap());
                }
            }
            0x16 => {
                // Handshake: type(1) len(3) body
                if body.len() > 4 {
                    let hs_type = body[0];
                    if hs_type == 0x02 {
                        // ServerHello: version at 4..6 of the *legacy* field
                        if body.len() >= 6 {
                            res.negotiated = u16_at(body, 4);
                        }
                        res.accepted = true;
                    } else if hs_type == 0x0b {
                        // Certificate (TLS 1.2 style list)
                        parse_certificate_tls12(body, res);
                        res.accepted = true;
                    }
                }
            }
            _ => {}
        }
        i = body_start + len;
    }
    // An alert after an accepted ServerHello is not a rejection.
    if res.negotiated.is_some() {
        res.accepted = true;
    }
}

// Very small ASN.1/DER walker: enough to pull validity, SANs and key size out
// of an X.509 certificate without any dependency.
fn der_len(b: &[u8], i: &mut usize) -> Option<usize> {
    if *i >= b.len() {
        return None;
    }
    let first = b[*i];
    *i += 1;
    if first < 0x80 {
        return Some(first as usize);
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 4 || *i + n > b.len() {
        return None;
    }
    let mut v = 0usize;
    for _ in 0..n {
        v = (v << 8) | b[*i] as usize;
        *i += 1;
    }
    Some(v)
}

fn der_enter(b: &[u8], i: &mut usize, tag: u8) -> Option<usize> {
    if *i >= b.len() || b[*i] != tag {
        return None;
    }
    *i += 1;
    der_len(b, i)
}

fn parse_time(b: &[u8]) -> i64 {
    // UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ)
    let s = String::from_utf8_lossy(b);
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    let (year, rest) = if digits.len() >= 14 {
        (digits[0..4].parse::<i32>().unwrap_or(1970), &digits[4..])
    } else if digits.len() >= 12 {
        let yy = digits[0..2].parse::<i32>().unwrap_or(70);
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
    } else {
        return 0;
    };
    let month = rest[0..2].parse::<u32>().unwrap_or(1);
    let day = rest[2..4].parse::<u32>().unwrap_or(1);
    let hour = rest[4..6].parse::<u32>().unwrap_or(0);
    let min = rest[6..8].parse::<u32>().unwrap_or(0);
    let sec = rest[8..10].parse::<u32>().unwrap_or(0);
    timestamp_of(year, month, day, hour, min, sec)
}

/// Days-from-civil algorithm (Howard Hinnant), no chrono dependency.
fn timestamp_of(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y } as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m as i64) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hh as i64 * 3600 + mm as i64 * 60 + ss as i64
}

fn parse_certificate_tls12(body: &[u8], res: &mut ProbeResult) {
    // body: type(1) len(3) | cert_list_len(3) | cert_len(3) cert_der ...
    if body.len() < 8 {
        return;
    }
    let mut i = 4usize;
    let total = match u24_at(body, i) {
        Some(v) => v,
        None => return,
    };
    i += 3;
    if i + 3 > body.len() {
        return;
    }
    let clen = match u24_at(body, i) {
        Some(v) => v,
        None => return,
    };
    i += 3;
    if i + clen > body.len() || clen > total {
        return;
    }
    let der = &body[i..i + clen];
    if let Some(info) = parse_cert_der(der) {
        res.cert = Some(info);
    }
}

fn parse_cert_der(der: &[u8]) -> Option<CertInfo> {
    // Walk TBSCertificate: version [0], serial, sigAlg, issuer, validity,
    // subject, subjectPublicKeyInfo, extensions [3]. Only the fields we report
    // are touched; anything unexpected simply ends the parse with a partial
    // CertInfo instead of an error.
    let mut info = CertInfo::default();
    let mut i = 0usize;
    der_enter(der, &mut i, 0x30)?;                       // Certificate
    der_enter(der, &mut i, 0x30)?;                       // TBSCertificate

    if der.get(i) == Some(&0xa0) {                       // explicit version
        i += 1;
        let l = der_len(der, &mut i)?;
        i += l;
    }
    let l = der_enter(der, &mut i, 0x02)?;               // serial
    i += l;

    let l = der_enter(der, &mut i, 0x30)?;               // signature algorithm
    let sig = der[i..(i + l).min(der.len())].to_vec();   // Vec: easier to compare
    let has = |value: u8| sig.iter().any(|b| *b == value);
    let rsa_oid = sig.windows(3).any(|w| w == [0x2a, 0x86, 0x48]);
    info.sig_alg = if rsa_oid && has(0x0b) {
        "sha256WithRSAEncryption".to_string()
    } else if has(0x0c) {
        "sha384/512WithRSAEncryption".to_string()
    } else if has(0x05) && !has(0x0b) {
        "sha1WithRSAEncryption".to_string()
    } else if has(0x0d) || has(0x08) {
        "ecdsa-with-SHA256/384".to_string()
    } else {
        "unknown".to_string()
    };
    i += l;

    let l = der_enter(der, &mut i, 0x30)?;               // issuer
    let issuer_start = i;
    let issuer = der[i..(i + l).min(der.len())].to_vec();
    i += l;

    let l = der_enter(der, &mut i, 0x30)?;               // validity
    let val_end = (i + l).min(der.len());
    let mut j = i;
    let mut times: [i64; 2] = [0, 0];
    for slot in times.iter_mut() {
        let tag = match der.get(j) {
            Some(t) => *t,
            None => break,
        };
        if tag != 0x17 && tag != 0x18 {
            break;
        }
        j += 1;
        let n = match der_len(der, &mut j) {
            Some(n) => n,
            None => break,
        };
        if j + n > der.len() {
            break;
        }
        *slot = parse_time(&der[j..j + n]);
        j += n;
    }
    info.not_before = times[0];
    info.not_after = times[1];
    i = val_end;

    let l = der_enter(der, &mut i, 0x30)?;               // subject
    let subject_start = i;
    let subject = der[i..(i + l).min(der.len())].to_vec();
    i += l;
    info.self_signed = !subject.is_empty() && subject == issuer;
    let _ = (issuer_start, subject_start);

    if let Some(spki_len) = der_enter(der, &mut i, 0x30) {   // subjectPublicKeyInfo
        let spki_end = (i + spki_len).min(der.len());
        // skip the AlgorithmIdentifier SEQUENCE, then read the key BIT STRING
        let mut k = i;
        if let Some(alg_len) = der_enter(der, &mut k, 0x30) {
            k += alg_len;
            if der.get(k) == Some(&0x03) {
                k += 1;
                if let Some(key_len) = der_len(der, &mut k) {
                    // RSA public key DER overhead is ~15 bytes around the modulus
                    let approx = (key_len.saturating_sub(15)) * 8;
                    info.subject_key_bits = if (1024..=8192).contains(&approx) { approx } else { 0 };
                }
            }
        }
        i = spki_end;
    }

    // subjectAltName: OID 55 1d 11, then [2] dNSName entries (0x82)
    if let Some(pos) = der.windows(3).position(|w| w == [0x55, 0x1d, 0x11]) {
        let mut m = pos + 3;
        // walk forward, collecting dNSName (0x82) entries until the next extension
        while m + 1 < der.len() && info.sans.len() < 8 {
            if der[m] == 0x06 && m + 2 < der.len() && der[m + 1] == 0x03 && der[m + 2] == 0x55 {
                break;                                    // next extension OID
            }
            if der[m] == 0x82 {
                let mut p = m + 1;
                if let Some(len) = der_len(der, &mut p) {
                    if len > 0 && len < 254 && p + len <= der.len() {
                        if let Ok(name) = std::str::from_utf8(&der[p..p + len]) {
                            if !name.is_empty()
                                && name.chars().all(|c| c.is_ascii_alphanumeric()
                                    || ".-*_:".contains(c))
                            {
                                info.sans.push(name.to_string());
                            }
                        }
                        m = p + len;
                        continue;
                    }
                }
            }
            m += 1;
        }
    }
    Some(info)
}

// ---------------------------------------------------------------- analysis
struct Finding {
    id: String,
    title: String,
    severity: String,
    evidence: String,
    remediation: String,
    cwe: String,
    cvss: f64,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn main() {
    let mut input = String::new();
    let _ = io::stdin().read_to_string(&mut input);
    let mut target_url = String::new();
    if input.contains('{') {
        if let Some(t) = json_field(&input, "target") {
            target_url = t;
        }
    }
    if target_url.is_empty() {
        if let Some(a) = std::env::args().nth(1) {
            target_url = a;
        }
    }
    if target_url.is_empty() {
        println!("{{\"module\":\"tlscheck\",\"ok\":false,\"error\":\"no target supplied\"}}");
        std::process::exit(2);
    }
    let t = match parse_target(&target_url) {
        Some(t) => t,
        None => {
            println!("{{\"module\":\"tlscheck\",\"ok\":false,\"error\":\"invalid target URL\"}}");
            std::process::exit(2);
        }
    };
    let timeout = json_field(&input, "timeout")
        .and_then(|v| v.parse::<f64>().ok())
        .map(|v| Duration::from_millis((v * 1000.0) as u64))
        .unwrap_or_else(|| Duration::from_secs(10));

    let legacy: [(u16, &str); 2] = [(0x0301, "TLSv1.0"), (0x0302, "TLSv1.1")];
    let modern: [u16; 2] = [0x0303, 0x0304];

    let mut findings: Vec<Finding> = Vec::new();

    // 1. weak protocol probes
    for (ver, name) in legacy.iter() {
        let r = probe(&t.host, t.port, *ver, timeout);
        if r.accepted {
            findings.push(Finding {
                id: format!("TLS-{}", name.replace('.', "-").to_uppercase()),
                title: format!("Server accepts {}", name),
                severity: "medium".to_string(),
                evidence: format!("A ClientHello limited to {} got a ServerHello back from {}:{}",
                                  name, t.host, t.port),
                remediation: "Disable TLS 1.0/1.1 in the server configuration (nginx: ssl_protocols TLSv1.2 TLSv1.3).".to_string(),
                cwe: "CWE-326".to_string(),
                cvss: 5.9,
            });
        }
    }

    // 2. do modern versions work at all?
    let mut modern_ok = false;
    let mut negotiated: Option<u16> = None;
    for ver in modern.iter() {
        let r = probe(&t.host, t.port, *ver, timeout);
        if r.accepted {
            modern_ok = true;
            if negotiated.is_none() {
                negotiated = r.negotiated;
            }
            break;
        }
    }
    if !modern_ok {
        findings.push(Finding {
            id: "TLS-UNREACHABLE".to_string(),
            title: "Could not complete a TLS 1.2/1.3 handshake".to_string(),
            severity: "info".to_string(),
            evidence: format!("No ServerHello for TLS 1.2 or 1.3 from {}:{}", t.host, t.port),
            remediation: "Confirm the port is open and serves HTTPS; if it only speaks legacy TLS that is a critical problem.".to_string(),
            cwe: String::new(),
            cvss: 0.0,
        });
    }

    // 3. certificate details from a TLS 1.2 probe that returns the chain
    let cert_probe = probe(&t.host, t.port, 0x0303, timeout);
    let mut cert_summary = String::from("unavailable");
    if let Some(c) = cert_probe.cert.clone() {
        let days_left = (c.not_after - now()) / 86400;
        cert_summary = format!("valid {}..{}, {} days left",
                               c.not_before, c.not_after, days_left);
        if c.not_after > 0 && c.not_after < now() {
            findings.push(Finding {
                id: "TLS-CERT-EXPIRED".to_string(),
                title: "TLS certificate is expired".to_string(),
                severity: "high".to_string(),
                evidence: format!("notAfter = {} (unix), expired {} days ago", c.not_after,
                                  (now() - c.not_after) / 86400),
                remediation: "Renew the certificate and automate renewal (certbot, ACME).".to_string(),
                cwe: "CWE-298".to_string(),
                cvss: 7.4,
            });
        } else if c.not_after > 0 && days_left < 30 {
            findings.push(Finding {
                id: "TLS-CERT-EXPIRING".to_string(),
                title: format!("TLS certificate expires in {} days", days_left),
                severity: "medium".to_string(),
                evidence: format!("notAfter = {} (unix)", c.not_after),
                remediation: "Renew now and add automated renewal monitoring.".to_string(),
                cwe: "CWE-298".to_string(),
                cvss: 4.8,
            });
        }
        if c.self_signed {
            findings.push(Finding {
                id: "TLS-CERT-SELF-SIGNED".to_string(),
                title: "TLS certificate is self-signed".to_string(),
                severity: "medium".to_string(),
                evidence: "issuer DN is identical to subject DN".to_string(),
                remediation: "Use a certificate from a publicly trusted CA.".to_string(),
                cwe: "CWE-295".to_string(),
                cvss: 5.9,
            });
        }
        if c.subject_key_bits > 0 && c.subject_key_bits < 2048 {
            findings.push(Finding {
                id: "TLS-CERT-WEAK-KEY".to_string(),
                title: format!("Certificate key is only {} bits", c.subject_key_bits),
                severity: "medium".to_string(),
                evidence: "RSA modulus shorter than 2048 bits".to_string(),
                remediation: "Reissue the certificate with a 2048+ bit RSA key or ECDSA P-256.".to_string(),
                cwe: "CWE-326".to_string(),
                cvss: 5.9,
            });
        }
        if c.sig_alg.contains("sha1") {
            findings.push(Finding {
                id: "TLS-CERT-SHA1".to_string(),
                title: "Certificate is signed with SHA-1".to_string(),
                severity: "medium".to_string(),
                evidence: "signatureAlgorithm OID indicates SHA-1".to_string(),
                remediation: "Reissue with SHA-256 or stronger.".to_string(),
                cwe: "CWE-327".to_string(),
                cvss: 5.0,
            });
        }
    }

    // 4. plain HTTP reachable at all? (informational, feeds the redirect check)
    let mut http_open = false;
    if t.port == 443 {
        let hp = format!("{}:80", t.host);
        if let Ok(mut it) = hp.to_socket_addrs() {
            if let Some(a) = it.next() {
                http_open = TcpStream::connect_timeout(&a, Duration::from_secs(3)).is_ok();
            }
        }
    }

    // ---- emit ----
    let tls_name = match negotiated {
        Some(0x0304) => "TLSv1.3",
        Some(0x0303) => "TLSv1.2",
        Some(0x0302) => "TLSv1.1",
        Some(0x0301) => "TLSv1.0",
        _ => "unknown",
    };
    let mut out = String::new();
    out.push_str(&format!(
        "{{\"module\":\"tlscheck\",\"ok\":true,\"target\":\"https://{}:{}\",",
        json_escape(&t.host), t.port));
    out.push_str(&format!(
        "\"data\":{{\"host\":\"{}\",\"port\":{},\"negotiated\":\"{}\",\"http_port_80_open\":{},",
        json_escape(&t.host), t.port, tls_name, http_open));
    if let Some(c) = cert_probe.cert.clone() {
        out.push_str(&format!(
            "\"certificate\":{{\"not_before\":{},\"not_after\":{},\"days_left\":{},\"self_signed\":{},\"key_bits\":{},\"sig_alg\":\"{}\",\"sans\":[",
            c.not_before, c.not_after, (c.not_after - now()) / 86400, c.self_signed,
            c.subject_key_bits, json_escape(&c.sig_alg)));
        for (i, san) in c.sans.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!("\"{}\"", json_escape(san)));
        }
        out.push_str("]},");
    } else {
        out.push_str(&format!("\"certificate\":null,\"cert_summary\":\"{}\",", json_escape(&cert_summary)));
    }
    out.push_str("\"strategy\":\"builtin-clienthello\"},");
    out.push_str("\"findings\":[");
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let extras = format!(
            "{}{}{}{}{}",
            if f.evidence.is_empty() { String::new() } else { format!(",\"evidence\":\"{}\"", json_escape(&f.evidence)) },
            if f.remediation.is_empty() { String::new() } else { format!(",\"remediation\":\"{}\"", json_escape(&f.remediation)) },
            if f.cwe.is_empty() { String::new() } else { format!(",\"cwe\":\"{}\"", json_escape(&f.cwe)) },
            format!(",\"cvss\":{}", f.cvss),
            ",\"reference\":\"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html\""
        );
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"category\":\"tls\",\"url\":\"https://{}:{}/\"{},\"module\":\"tlscheck\"}}",
            json_escape(&f.id), json_escape(&f.title), f.severity,
            json_escape(&t.host), t.port, extras));
    }
    out.push_str("]}");
    println!("{}", out);
}
