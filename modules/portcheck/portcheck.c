/*
 * portcheck.c - fast TCP port + service-banner checker (C, Linux)
 *
 * Part of WebMisconfigurationScanner (by mrdineshpathro).
 * AUTHORIZED TESTING ONLY.
 *
 * What it does: opens TCP connections (no exploitation, no payloads) to a
 * fixed list of common web/administrative ports on the target host and, if
 * the service greets first (SSH/FTP/SMTP/MySQL...), reads a short banner.
 * All connects are non-blocking and polled together, so 20 ports cost about
 * as much time as one.
 *
 * Usage:
 *   portcheck https://example.com
 *   PORTCHECK_PORTS=80,443,8080 PORTCHECK_TIMEOUT_MS=2500 portcheck host
 *   PORTCHECK_BANNERS=0 portcheck host        # skip banner reads
 *
 * Output: one JSON object on stdout (see docs/MODULES.md).
 *
 * Build: gcc -O2 -Wall -Wextra -o build/portcheck modules/portcheck/portcheck.c
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_PORTS 64
#define BANNER_LEN 256
#define DEFAULT_TIMEOUT_MS 2500

/* Ports that are worth reporting if reachable from the internet. */
static const int DEFAULT_PORTS[] = {
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    1433, 2375, 3000, 3306, 3389, 5432, 5900, 6379,
    8000, 8080, 8443, 8888, 9200, 11211, 27017
};
static const int DEFAULT_PORT_COUNT = (int)(sizeof(DEFAULT_PORTS) / sizeof(DEFAULT_PORTS[0]));

/* ------------------------------------------------------------------ utils */
static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void json_escape(const char *in, char *out, size_t outlen)
{
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 8 < outlen; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            out[o++] = ' ';
        } else if (c < 0x20 || c > 0x7e) {
            out[o++] = '.';                 /* keep JSON strictly ASCII */
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

/* Extract host[:port][/path] into host (no brackets for IPv6). */
static int parse_host(const char *url, char *host, size_t hostlen, int *port)
{
    const char *p = strstr(url, "://");
    const char *end;
    *port = 0;
    if (p) {
        p += 3;
    } else {
        p = url;
    }
    if (*p == '[') {                       /* literal IPv6 */
        p++;
        end = strchr(p, ']');
        if (!end) return -1;
        size_t n = (size_t)(end - p);
        if (n >= hostlen) return -1;
        memcpy(host, p, n);
        host[n] = '\0';
        if (end[1] == ':') *port = atoi(end + 2);
        return 0;
    }
    end = p;
    while (*end && *end != ':' && *end != '/' && *end != '?' && *end != '#') end++;
    size_t n = (size_t)(end - p);
    if (n == 0 || n >= hostlen) return -1;
    memcpy(host, p, n);
    host[n] = '\0';
    if (*end == ':') *port = atoi(end + 1);
    return 0;
}

static int parse_ports(const char *spec, int *ports, int max)
{
    int count = 0;
    const char *p = spec;
    while (*p && count < max) {
        char *endp = NULL;
        long v = strtol(p, &endp, 10);
        if (endp == p) break;
        if (v > 0 && v < 65536) ports[count++] = (int)v;
        p = endp;
        while (*p == ',' || *p == ' ') p++;
        if (*p == '\0') break;
    }
    return count;
}

/* ------------------------------------------------------------------- main */
int main(int argc, char **argv)
{
    char host[256] = {0};
    int explicit_port = 0;
    if (argc < 2) {
        printf("{\"module\":\"portcheck\",\"ok\":false,"
               "\"error\":\"usage: portcheck <url>\"}\n");
        return 2;
    }
    if (parse_host(argv[1], host, sizeof(host), &explicit_port) != 0) {
        printf("{\"module\":\"portcheck\",\"ok\":false,"
               "\"error\":\"could not parse host from URL\"}\n");
        return 2;
    }

    /* Resolve once. */
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int gai = getaddrinfo(host, NULL, &hints, &res);
    if (gai != 0) {
        printf("{\"module\":\"portcheck\",\"ok\":false,\"target\":\"%s\","
               "\"error\":\"DNS resolution failed: %s\"}\n", host,
               gai_strerror(gai));
        return 0;                           /* reported, non-fatal */
    }

    int ports[MAX_PORTS];
    int nports = 0;
    const char *spec = getenv("PORTCHECK_PORTS");
    if (spec && *spec) {
        nports = parse_ports(spec, ports, MAX_PORTS);
    } else {
        for (int i = 0; i < DEFAULT_PORT_COUNT; i++) ports[nports++] = DEFAULT_PORTS[i];
    }
    if (explicit_port > 0) {               /* always include the URL's own port */
        int already = 0;
        for (int i = 0; i < nports; i++) if (ports[i] == explicit_port) already = 1;
        if (!already && nports < MAX_PORTS) ports[nports++] = explicit_port;
    }

    int timeout_ms = DEFAULT_TIMEOUT_MS;
    const char *tenv = getenv("PORTCHECK_TIMEOUT_MS");
    if (tenv && *tenv) {
        int v = atoi(tenv);
        if (v >= 100 && v <= 30000) timeout_ms = v;
    }
    int grab_banners = 1;
    const char *benv = getenv("PORTCHECK_BANNERS");
    if (benv && strcmp(benv, "0") == 0) grab_banners = 0;

    struct pollfd pfds[MAX_PORTS];
    int sock_of[MAX_PORTS];
    double start_of[MAX_PORTS];
    char state[MAX_PORTS];                 /* 0 = connecting, 1 = open, 2 = closed/err */
    memset(state, 0, sizeof(state));

    for (int i = 0; i < nports; i++) {
        sock_of[i] = -1;
        pfds[i].fd = -1;
        pfds[i].events = POLLOUT;
        pfds[i].revents = 0;
        start_of[i] = now_ms();
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                            ai->ai_protocol);
            if (fd < 0) continue;
            struct sockaddr_storage ss;
            memcpy(&ss, ai->ai_addr, ai->ai_addrlen);
            if (ai->ai_family == AF_INET)
                ((struct sockaddr_in *)&ss)->sin_port = htons((uint16_t)ports[i]);
            else if (ai->ai_family == AF_INET6)
                ((struct sockaddr_in6 *)&ss)->sin6_port = htons((uint16_t)ports[i]);
            int rc = connect(fd, (struct sockaddr *)&ss, ai->ai_addrlen);
            if (rc == 0) {
                state[i] = 1;
                sock_of[i] = fd;
                break;
            }
            if (errno == EINPROGRESS) {
                state[i] = 0;
                sock_of[i] = fd;
                pfds[i].fd = fd;
                break;
            }
            close(fd);
        }
        if (sock_of[i] == -1) state[i] = 2;
    }

    /* Wait for all in-flight connects together. */
    double deadline = now_ms() + timeout_ms;
    for (;;) {
        double left = deadline - now_ms();
        if (left <= 0) break;
        int inflight = 0;
        for (int i = 0; i < nports; i++) if (state[i] == 0 && pfds[i].fd >= 0) inflight++;
        if (inflight == 0) break;
        int rc = poll(pfds, (nfds_t)nports, (int)left);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < nports; i++) {
            if (state[i] != 0 || pfds[i].fd < 0) continue;
            if (pfds[i].revents & (POLLOUT | POLLERR | POLLHUP)) {
                int err = 0;
                socklen_t elen = sizeof(err);
                if (getsockopt(pfds[i].fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0)
                    state[i] = 1;
                else
                    state[i] = 2;
            }
        }
    }
    /* Anything still connecting at the deadline is treated as filtered. */
    for (int i = 0; i < nports; i++) {
        if (state[i] == 0) {
            state[i] = 2;
            close(sock_of[i]);
        }
    }

    /* Print JSON. */
    char host_esc[512], ipbuf[INET6_ADDRSTRLEN] = "";
    json_escape(host, host_esc, sizeof(host_esc));
    void *addr = NULL;
    if (res->ai_family == AF_INET) addr = &((struct sockaddr_in *)res->ai_addr)->sin_addr;
    else if (res->ai_family == AF_INET6) addr = &((struct sockaddr_in6 *)res->ai_addr)->sin6_addr;
    if (addr) inet_ntop(res->ai_family, addr, ipbuf, sizeof(ipbuf));

    printf("{\"module\":\"portcheck\",\"ok\":true,\"target\":\"%s\","
           "\"data\":{\"host\":\"%s\",\"resolved\":\"%s\",\"ports_scanned\":%d,"
           "\"timeout_ms\":%d},\"ports\":[",
           host_esc, host_esc, ipbuf, nports, timeout_ms);

    int first = 1, open_count = 0;
    for (int i = 0; i < nports; i++) {
        char banner[BANNER_LEN] = "";
        if (state[i] == 1) {
            open_count++;
            if (grab_banners && sock_of[i] >= 0) {
                struct timeval tv = {0, 350000};   /* 350 ms */
                setsockopt(sock_of[i], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                ssize_t n = recv(sock_of[i], banner, sizeof(banner) - 1, 0);
                if (n > 0) banner[n] = '\0';
                else banner[0] = '\0';
            }
        }
        if (sock_of[i] >= 0) {
            close(sock_of[i]);
            sock_of[i] = -1;
        }
        if (state[i] != 1) continue;            /* only report open ports */

        char banner_esc[BANNER_LEN * 2];
        json_escape(banner, banner_esc, sizeof(banner_esc));
        printf("%s{\"port\":%d,\"open\":true,\"rtt_ms\":%.1f,\"banner\":\"%s\"}",
               first ? "" : ",", ports[i], now_ms() - start_of[i], banner_esc);
        first = 0;
    }
    /* Ports are turned into findings by main.py (severity depends on context),
       but the module contract says every module ships a "findings" array. */
    printf("],\"open_count\":%d,\"findings\":[]}\n", open_count);

    freeaddrinfo(res);
    return 0;
}
