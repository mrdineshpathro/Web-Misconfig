// timing.cpp - response-time analyser + HTTP header cross-check (C++)
//
// Part of WebMisconfigurationScanner (by mrdineshpathro). AUTHORIZED TESTING ONLY.
//
// Two modes:
//   1. service (default when JSON arrives on stdin):
//        {"target":"https://example.com","samples":5,"timeout":10}
//      -> measures TCP connect, TLS handshake and time-to-first-byte for
//         several samples, and reports:
//           * unstable/slow responses (possible WAF, rate limiting, or a
//             timing side channel worth a manual look)
//           * missing security headers seen by this client (cross-check of
//             the python and PowerShell modules)
//           * redirect behaviour of the https endpoint
//   2. CLI fallback:  timing https://example.com [samples]
//
// Output: one JSON object on stdout.
//
// Build:
//   g++ -O2 -Wall -Wextra -std=c++17 -o build/timing modules/timing/timing.cpp
//
// Dependencies: POSIX sockets + OpenSSL (libssl-dev).

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <numeric>
#include <sstream>
#include <string>
#include <vector>

#if !defined(WMS_NO_OPENSSL) && defined(__has_include)
#  if __has_include(<openssl/ssl.h>)
#    define WMS_HAVE_OPENSSL 1
#  endif
#endif
#ifdef WMS_HAVE_OPENSSL
#  include <openssl/err.h>
#  include <openssl/ssl.h>
#endif

namespace {

using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

// ---------------------------------------------------------------- tiny JSON
// Enough JSON to read the flat context object main.py sends. No dependencies.
class Json {
  public:
    static std::map<std::string, std::string> flat_parse(const std::string& in) {
        std::map<std::string, std::string> out;
        size_t i = 0;
        while (i < in.size()) {
            if (in[i] != '"') { ++i; continue; }
            std::string key = read_string(in, i);
            while (i < in.size() && (in[i] == ' ' || in[i] == ':')) ++i;
            if (i >= in.size()) break;
            if (in[i] == '"') {
                out[key] = read_string(in, i);
            } else if (in[i] == '{' || in[i] == '[') {
                out[key] = read_container(in, i);
            } else {
                size_t start = i;
                while (i < in.size() && in[i] != ',' && in[i] != '}' && in[i] != '\n') ++i;
                std::string v = in.substr(start, i - start);
                while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
                if (v == "true") v = "1";
                if (v == "false" || v == "null") v = "";
                out[key] = v;
            }
        }
        return out;
    }

    static std::string escape(const std::string& in) {
        std::string out;
        for (char c : in) {
            unsigned char u = static_cast<unsigned char>(c);
            if (c == '"' || c == '\\') { out += '\\'; out += c; }
            else if (c == '\n' || c == '\r' || c == '\t') out += ' ';
            else if (u < 0x20 || u > 0x7e) out += '.';
            else out += c;
        }
        return out;
    }

  private:
    static std::string read_string(const std::string& in, size_t& i) {
        std::string out;
        if (i < in.size() && in[i] == '"') ++i;
        while (i < in.size() && in[i] != '"') {
            if (in[i] == '\\' && i + 1 < in.size()) {
                ++i;
                switch (in[i]) {
                    case 'n': out += '\n'; break;
                    case 't': out += '\t'; break;
                    case 'r': out += '\r'; break;
                    default: out += in[i]; break;
                }
                ++i;
            } else {
                out += in[i++];
            }
        }
        if (i < in.size()) ++i;
        return out;
    }
    static std::string read_container(const std::string& in, size_t& i) {
        char open = in[i];
        char close = open == '{' ? '}' : ']';
        int depth = 0;
        size_t start = i;
        bool in_str = false;
        for (; i < in.size(); ++i) {
            if (in[i] == '"' && (i == 0 || in[i - 1] != '\\')) in_str = !in_str;
            if (in_str) continue;
            if (in[i] == open) ++depth;
            if (in[i] == close && --depth == 0) { ++i; break; }
        }
        return in.substr(start, i - start);
    }
};

// ------------------------------------------------------------------- target
struct Target {
    std::string scheme = "http";
    std::string host;
    int port = 80;
    std::string path = "/";
    std::string root;
};

Target parse_url(const std::string& url_in) {
    Target t;
    std::string url = url_in;
    auto pos = url.find("://");
    if (pos != std::string::npos) {
        t.scheme = url.substr(0, pos);
        url = url.substr(pos + 3);
    }
    auto slash = url.find('/');
    std::string hostport = slash == std::string::npos ? url : url.substr(0, slash);
    t.path = slash == std::string::npos ? "/" : url.substr(slash);
    t.port = t.scheme == "https" ? 443 : 80;
    if (!hostport.empty() && hostport[0] == '[') {
        auto end = hostport.find(']');
        t.host = hostport.substr(1, end - 1);
        if (end != std::string::npos && end + 1 < hostport.size() && hostport[end + 1] == ':')
            t.port = std::atoi(hostport.c_str() + end + 2);
    } else {
        auto colon = hostport.rfind(':');
        if (colon != std::string::npos) {
            t.host = hostport.substr(0, colon);
            t.port = std::atoi(hostport.c_str() + colon + 1);
        } else {
            t.host = hostport;
        }
    }
    bool default_port = (t.scheme == "https" && t.port == 443) ||
                        (t.scheme == "http" && t.port == 80);
    t.root = t.scheme + "://" + t.host + (default_port ? "" : ":" + std::to_string(t.port));
    return t;
}

// -------------------------------------------------------------------- probe
struct Probe {
    bool ok = false;
    std::string error;
    double connect_ms = 0, handshake_ms = 0, ttfb_ms = 0;
    int status = 0;
    std::string headers_raw;                 // lower-cased header block
    std::map<std::string, std::string> headers;
    std::string location;
    std::string tls_version;
};

bool resolve(const Target& t, sockaddr_storage& ss, socklen_t& slen, std::string& err) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(t.host.c_str(), std::to_string(t.port).c_str(), &hints, &res) != 0 || !res) {
        err = "dns resolution failed";
        return false;
    }
    std::memcpy(&ss, res->ai_addr, res->ai_addrlen);
    slen = res->ai_addrlen;
    freeaddrinfo(res);
    return true;
}

Probe probe_once(const Target& t, int timeout_s) {
    Probe p;
    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!resolve(t, ss, slen, p.error)) return p;

    auto t0 = Clock::now();
    int fd = ::socket(ss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) { p.error = "socket() failed"; return p; }
    timeval tv{timeout_s, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (::connect(fd, reinterpret_cast<sockaddr*>(&ss), slen) != 0) {
        p.error = std::string("connect failed: ") + std::strerror(errno);
        ::close(fd);
        return p;
    }
    p.connect_ms = ms_since(t0);

#ifdef WMS_HAVE_OPENSSL
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { p.error = "SSL_CTX_new failed"; ::close(fd); return p; }
    SSL_CTX_set_min_proto_version(ctx, 0);            // observe any version
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);  // inspection only

    int sock_for_ssl = fd;
    SSL* ssl = nullptr;
    if (t.scheme == "https") {
        ssl = SSL_new(ctx);
        SSL_set_tlsext_host_name(ssl, t.host.c_str());
        SSL_set_fd(ssl, fd);
        auto t1 = Clock::now();
        if (SSL_connect(ssl) != 1) {
            p.error = std::string("tls handshake failed: ") +
                      ERR_error_string(ERR_get_error(), nullptr);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            ::close(fd);
            return p;
        }
        p.handshake_ms = ms_since(t1);
        p.tls_version = SSL_get_version(ssl);
        sock_for_ssl = -1;
    }
#else
    if (t.scheme == "https") {
        p.error = "built without OpenSSL: cannot speak TLS "
                  "(install libssl-dev and rebuild for https timing)";
        ::close(fd);
        return p;
    }
#endif

    std::ostringstream req;
    req << "GET " << t.path << " HTTP/1.1\r\n"
        << "Host: " << t.host << "\r\n"
        << "User-Agent: WebMisconfigScanner/1.0 (timing module, authorized testing)\r\n"
        << "Accept: */*\r\n"
        << "Accept-Encoding: identity\r\n"
        << "Connection: close\r\n\r\n";
    std::string request = req.str();

    auto t2 = Clock::now();
    size_t sent = 0;
    while (sent < request.size()) {
#ifdef WMS_HAVE_OPENSSL
        ssize_t n = ssl ? SSL_write(ssl, request.data() + sent,
                                    static_cast<int>(request.size() - sent))
                        : ::send(fd, request.data() + sent, request.size() - sent, 0);
#else
        ssize_t n = ::send(fd, request.data() + sent, request.size() - sent, 0);
#endif
        if (n <= 0) {
            p.error = "send failed";
            break;
        }
        sent += static_cast<size_t>(n);
    }

    if (p.error.empty()) {
        std::string buf;
        char tmp[4096];
        bool first_byte = false;
        for (int i = 0; i < 256; i++) {                // read at most 1 MiB
#ifdef WMS_HAVE_OPENSSL
            ssize_t n = ssl ? SSL_read(ssl, tmp, sizeof(tmp) - 1)
                            : ::recv(fd, tmp, sizeof(tmp) - 1, 0);
#else
            ssize_t n = ::recv(fd, tmp, sizeof(tmp) - 1, 0);
#endif
            if (n <= 0) break;
            if (!first_byte) {
                p.ttfb_ms = ms_since(t2);
                first_byte = true;
            }
            tmp[n] = '\0';
            buf.append(tmp, static_cast<size_t>(n));
            auto hend = buf.find("\r\n\r\n");
            if (hend != std::string::npos) { buf.resize(hend); break; }
        }
        p.ok = !buf.empty();
        auto eol = buf.find("\r\n");
        std::string status_line = buf.substr(0, eol);
        std::istringstream status_stream(status_line);
        std::string http_ver;
        status_stream >> http_ver >> p.status;
        p.headers_raw = buf;
        std::string lowered = buf;
        std::transform(lowered.begin(), lowered.end(), lowered.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        std::istringstream lines(lowered);
        std::string line;
        std::getline(lines, line);                     // status line
        while (std::getline(lines, line)) {
            auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string name = line.substr(0, colon);
            std::string value = line.substr(colon + 1);
            while (!value.empty() && value.front() == ' ') value.erase(value.begin());
            while (!value.empty() && (value.back() == '\r' || value.back() == ' '))
                value.pop_back();
            p.headers[name] = value;
        }
        auto loc = p.headers.find("location");
        if (loc != p.headers.end()) p.location = loc->second;
    }

#ifdef WMS_HAVE_OPENSSL
    if (ssl) SSL_free(ssl);
    SSL_CTX_free(ctx);
    (void)sock_for_ssl;
#endif
    ::close(fd);
    return p;
}

}  // namespace

int main(int argc, char** argv) {
    std::map<std::string, std::string> ctx;
    if (!isatty(0) && argc == 1) {
        std::ostringstream ss;
        ss << std::cin.rdbuf();
        std::string input = ss.str();
        if (!input.empty()) {
            // Only try JSON if it looks like JSON (a bare URL is also allowed).
            if (input.find('{') != std::string::npos) ctx = Json::flat_parse(input);
        }
    }
    std::string target_url;
    if (ctx.count("target")) target_url = ctx["target"];
    else if (argc > 1) target_url = argv[1];

    if (target_url.empty()) {
        std::cout << "{\"module\":\"timing\",\"ok\":false,"
                     "\"error\":\"no target (expected JSON on stdin or URL argument)\"}\n";
        return 2;
    }

    Target t = parse_url(target_url);
    int samples = 3;
    if (ctx.count("samples")) samples = std::max(1, std::min(10, std::atoi(ctx["samples"].c_str())));
    else if (argc > 2) samples = std::max(1, std::min(10, std::atoi(argv[2])));
    int timeout_s = 10;
    if (ctx.count("timeout")) {
        double v = std::atof(ctx["timeout"].c_str());
        if (v >= 1) timeout_s = static_cast<int>(v);
    }

#ifdef WMS_HAVE_OPENSSL
    SSL_library_init();
    SSL_load_error_strings();
#endif

    std::vector<Probe> probes;
    for (int i = 0; i < samples; i++) probes.push_back(probe_once(t, timeout_s));

    std::vector<double> ttfb;
    int failures = 0;
    for (auto& p : probes) {
        if (p.ok) ttfb.push_back(p.ttfb_ms);
        if (!p.ok) failures++;
    }

    double mean = 0, jitter = 0, p95 = 0;
    if (!ttfb.empty()) {
        mean = std::accumulate(ttfb.begin(), ttfb.end(), 0.0) / ttfb.size();
        double var = 0;
        for (double v : ttfb) var += (v - mean) * (v - mean);
        var /= ttfb.size();
        jitter = std::sqrt(var);
        auto sorted = ttfb;
        std::sort(sorted.begin(), sorted.end());
        p95 = sorted[static_cast<size_t>(std::min<double>(sorted.size() - 1, 0.95 * sorted.size()))];
    }

    // Findings
    struct F {
        std::string id, title, severity, category, evidence, remediation, reference, cwe;
        double cvss;
    };
    std::vector<F> findings;

    const Probe& last = probes.back();
    if (last.ok) {
        struct Need {
            const char* header;
            const char* id;
            const char* title;
            const char* sev;
        };
        const Need needs[] = {
            {"content-security-policy", "HDR-CSP", "Missing Content-Security-Policy header", "medium"},
            {"strict-transport-security", "HDR-HSTS", "Missing Strict-Transport-Security header", "medium"},
            {"x-frame-options", "HDR-XFO", "Missing X-Frame-Options header", "low"},
            {"x-content-type-options", "HDR-XCTO", "Missing X-Content-Type-Options header", "low"},
            {"referrer-policy", "HDR-REFERRER", "Missing Referrer-Policy header", "low"},
            {"permissions-policy", "HDR-PERMISSIONS", "Missing Permissions-Policy header", "info"},
        };
        for (const auto& n : needs) {
            if (t.scheme != "https" && std::strcmp(n.id, "HDR-HSTS") == 0) continue;
            if (last.headers.count(n.header)) continue;
            if (std::strcmp(n.header, "x-frame-options") == 0 &&
                last.headers.count("content-security-policy") &&
                last.headers.at("content-security-policy").find("frame-ancestors") != std::string::npos)
                continue;
            findings.push_back({n.id, n.title, n.sev, "headers",
                                std::string("Confirmed by independent C++ client: header '") +
                                    n.header + "' absent on " + t.root + "/",
                                "Send the header on every response (see OWASP Secure Headers).",
                                "https://owasp.org/www-project-secure-headers/", "CWE-693", 4.3});
        }
        // TLS version actually negotiated
        if (t.scheme == "https" && !last.tls_version.empty()) {
            if (last.tls_version == "TLSv1" || last.tls_version == "TLSv1.1") {
                findings.push_back({"TLS-NEGOTIATED-OLD", "Server negotiated a broken TLS version",
                                    "medium", "tls",
                                    "Negotiated " + last.tls_version + " with " + t.host,
                                    "Disable TLS 1.0/1.1; require TLS 1.2+.",
                                    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                                    "CWE-326", 5.9});
            }
        }
        // Redirect to https?
        if (t.scheme == "http" && last.location.rfind("https://", 0) != 0) {
            findings.push_back({"REDIRECT-MISSING", "HTTP endpoint does not redirect to HTTPS",
                                "high", "headers",
                                "GET " + t.root + "/ returned " + std::to_string(last.status) +
                                    " without an https:// Location",
                                "301 redirect all HTTP to HTTPS and enable HSTS.",
                                "https://owasp.org/www-project-top-ten/", "CWE-319", 7.4});
        }
    }

    // Timing stability
    if (ttfb.size() >= 2 && mean > 0 && jitter / mean > 0.5) {
        std::ostringstream ev;
        ev << "TTFB jitter " << static_cast<int>(100 * jitter / mean)
           << "% over " << ttfb.size() << " samples (mean "
           << static_cast<int>(mean * 100) / 100.0 << " ms, p95 "
           << static_cast<int>(p95 * 100) / 100.0 << " ms)";
        findings.push_back({"TIMING-UNSTABLE", "Highly variable response times", "info", "timing",
                            ev.str(),
                            "Investigate rate limiting, WAF, load balancing or a "
                            "time-based side channel in authentication logic.",
                            "https://owasp.org/www-community/attacks/Timing_attack", "CWE-208", 0.0});
    }
    if (mean > 2000) {
        std::ostringstream ev;
        ev << "Mean time-to-first-byte " << static_cast<int>(mean) << " ms";
        findings.push_back({"TIMING-SLOW", "Very slow responses (> 2 s TTFB)", "info", "timing",
                            ev.str(), "Check origin latency and caching; slow responses "
                            "help denial-of-service attempts.",
                            "", "CWE-400", 0.0});
    }
    if (failures == samples) {
        findings.push_back({"TIMING-UNREACHABLE", "Target did not answer any timing sample",
                            "info", "timing",
                            last.error.empty() ? "all probes failed" : last.error,
                            "Confirm the service is up and reachable from this host.", "",
                            "", 0.0});
    }

    // ---- emit JSON ----
    std::ostringstream out;
    out << "{\"module\":\"timing\",\"ok\":true,\"target\":\"" << Json::escape(t.root) << "\",";
    out << "\"data\":{\"samples\":" << samples << ",\"successful\":" << ttfb.size()
        << ",\"mean_ttfb_us\":" << static_cast<long>(mean * 1000.0)
        << ",\"mean_ttfb_ms\":" << static_cast<double>(static_cast<int>(mean * 100.0) / 100.0)
        << ",\"p95_ttfb_us\":" << static_cast<long>(p95 * 1000.0)
        << ",\"p95_ttfb_ms\":" << static_cast<double>(static_cast<int>(p95 * 100.0) / 100.0)
        << ",\"jitter_ms\":" << static_cast<double>(static_cast<int>(jitter * 100.0) / 100.0)
        << ",\"tls_version\":\"" << Json::escape(last.tls_version) << "\""
        << ",\"status\":" << last.status << ",\"server\":\""
        << Json::escape(last.headers.count("server") ? last.headers.at("server") : "") << "\""
        << "},\"findings\":[";
    for (size_t i = 0; i < findings.size(); i++) {
        const F& f = findings[i];
        out << (i ? "," : "")
            << "{\"id\":\"" << Json::escape(f.id)
            << "\",\"title\":\"" << Json::escape(f.title)
            << "\",\"severity\":\"" << f.severity
            << "\",\"category\":\"" << f.category
            << "\",\"url\":\"" << Json::escape(t.root) << "/"
            << "\",\"evidence\":\"" << Json::escape(f.evidence)
            << "\",\"remediation\":\"" << Json::escape(f.remediation)
            << "\",\"reference\":\"" << Json::escape(f.reference)
            << "\",\"cwe\":\"" << f.cwe
            << "\",\"cvss\":" << f.cvss
            << ",\"module\":\"timing\"}";
    }
    out << "]}\n";
    std::cout << out.str();
    return 0;
}
