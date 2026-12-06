// pathfinder.go - concurrent sensitive-path discovery (Go)
//
// Part of WebMisconfigurationScanner (by mrdineshpathro). AUTHORIZED TESTING ONLY.
//
// Probes a fixed list of well-known sensitive paths with plain GET requests and
// reports only what is genuinely exposed. Two safety nets keep false positives
// down:
//
//   1. soft-404 fingerprinting - two random paths are requested first; any
//      response that looks identical to them (same status + similar body) is
//      treated as "not found", which defeats catch-all SPA routers.
//   2. content confirmation - a file is only reported when its body matches
//      the expected signature (.git/HEAD starts with "ref:", .env contains
//      KEY=VALUE lines, backup.zip starts with "PK", ...).
//
// Usage:
//   echo '{"target":"https://example.com","threads":20,"timeout":8}' | ./pathfinder
//   ./pathfinder https://example.com
//
// Output: one JSON object on stdout.
//
// Build (no third-party modules):
//   go build -trimpath -ldflags "-s -w" -o build/pathfinder modules/pathfinder/pathfinder.go

package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxBody     = 64 * 1024 // only ever read 64 KiB per probe
	userAgent   = "WebMisconfigScanner/1.0 (pathfinder, authorized testing)"
	maxPerHost  = 60
)

type pathSpec struct {
	Path     string
	Desc     string
	Severity string
	// Confirm returns true when the body really looks like the exposed file.
	// A nil Confirm means "status 200 is enough", used only for pages that
	// must actively include a marker to avoid soft-404 noise.
	Confirm func(body []byte, headers http.Header) bool
	Marker  string // human readable expectation, shown as evidence
}

type context struct {
	Target  string  `json:"target"`
	Threads int     `json:"threads"`
	Timeout float64 `json:"timeout"`
}

type result struct {
	Path     string  `json:"path"`
	Status   int     `json:"status"`
	Length   int     `json:"length"`
	Severity string  `json:"severity"`
	Title    string  `json:"title"`
	Evidence string  `json:"evidence"`
	URL      string  `json:"url"`
	Category string  `json:"category"`
	Group    string  `json:"group"`
	Exposed  bool    `json:"exposed"`
	Duration float64 `json:"duration_ms"`
}

type payload struct {
	Module   string   `json:"module"`
	OK       bool     `json:"ok"`
	Target   string   `json:"target"`
	Error    string   `json:"error,omitempty"`
	Data     interface{}     `json:"data,omitempty"`
	Findings []map[string]interface{} `json:"findings"`
}

var (
	envLine    = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=`)
	phpinfoTag = regexp.MustCompile(`(?i)(phpinfo\(\)|PHP Version|php_version)`)
	htmlTag    = regexp.MustCompile(`(?i)<html|<body|<!doctype html`)
)

func contains(b []byte, s string) bool { return strings.Contains(string(b), s) }

// ------------------------------------------------------------------ path list
func paths() []pathSpec {
	gitHead := func(b []byte, h http.Header) bool {
		s := strings.TrimSpace(string(b))
		return strings.HasPrefix(s, "ref:") || regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(s)
	}
	envFile := func(b []byte, h http.Header) bool { return envLine.Match(b) }
	zipFile := func(b []byte, h http.Header) bool { return len(b) > 3 && string(b[:2]) == "PK" }
	dsStore := func(b []byte, h http.Header) bool { return len(b) > 6 && string(b[:4]) == "\x00\x00\x00\x01" }
	sqlFile := func(b []byte, h http.Header) bool {
		s := strings.ToLower(string(b))
		return strings.Contains(s, "insert into") || strings.Contains(s, "create table") ||
			strings.Contains(s, "mysqldump") || strings.Contains(s, "-- mysql dump")
	}
	yamlFile := func(b []byte, h http.Header) bool {
		s := string(b)
		return strings.Contains(s, "version:") || strings.Contains(s, "services:") ||
			strings.Contains(s, "apiVersion:")
	}
	keyFile := func(b []byte, h http.Header) bool {
		return contains(b, "PRIVATE KEY") || contains(b, "BEGIN OPENSSH")
	}
	confFile := func(b []byte, h http.Header) bool {
		s := string(b)
		return strings.Contains(s, "<?xml") || strings.Contains(s, "server {") ||
			strings.Contains(s, "Listen ") || strings.Contains(s, "RewriteEngine") ||
			strings.Contains(s, "root:")
	}
	marker := func(needle string) func([]byte, http.Header) bool {
		return func(b []byte, h http.Header) bool { return contains(b, needle) }
	}
	// regexp confirms: the field is a func, so wrap the compiled patterns.
	rx := func(pattern *regexp.Regexp) func([]byte, http.Header) bool {
		return func(b []byte, h http.Header) bool { return pattern.Match(b) }
	}

	return []pathSpec{
		{"/.git/HEAD", "Exposed Git repository metadata", "high", gitHead, "git ref or SHA in body"},
		{"/.git/config", "Exposed Git configuration (may contain credentials)", "high",
			marker("[core]"), "[core] section"},
		{"/.git/logs/HEAD", "Exposed Git reflog (commit history, author emails)", "medium",
			marker("commit"), "reflog entries"},
		{"/.svn/entries", "Exposed Subversion metadata", "medium", marker("dir"), "svn entries"},
		{"/.hg/requires", "Exposed Mercurial metadata", "medium", marker("revlog"), "hg requires"},
		{"/.env", "Exposed environment file (database passwords, API keys)", "critical",
			envFile, "KEY=VALUE lines"},
		{"/.env.local", "Exposed environment file", "critical", envFile, "KEY=VALUE lines"},
		{"/.env.production", "Exposed production environment file", "critical", envFile, "KEY=VALUE lines"},
		{"/.env.bak", "Exposed environment backup", "critical", envFile, "KEY=VALUE lines"},
		{"/config.php.bak", "Exposed PHP config backup", "high", marker("<?php"), "PHP source"},
		{"/config.bak", "Exposed configuration backup", "high", confFile, "config syntax"},
		{"/web.config", "Exposed IIS web.config", "high", marker("<configuration"), "<configuration>"},
		{"/.DS_Store", "Exposed macOS .DS_Store (leaks file names)", "low", dsStore, "Bud1 magic"},
		{"/backup.zip", "Exposed site backup archive", "critical", zipFile, "PK zip magic"},
		{"/www.zip", "Exposed site backup archive", "critical", zipFile, "PK zip magic"},
		{"/site.zip", "Exposed site backup archive", "critical", zipFile, "PK zip magic"},
		{"/backup.tar.gz", "Exposed site backup archive", "critical", zipFile, "gzip magic"},
		{"/backup.sql", "Exposed database dump", "critical", sqlFile, "SQL statements"},
		{"/db.sql", "Exposed database dump", "critical", sqlFile, "SQL statements"},
		{"/dump.sql", "Exposed database dump", "critical", sqlFile, "SQL statements"},
		{"/id_rsa", "Exposed private SSH key", "critical", keyFile, "PEM private key"},
		{"/.ssh/id_rsa", "Exposed private SSH key", "critical", keyFile, "PEM private key"},
		{"/.aws/credentials", "Exposed AWS credentials file", "critical",
			marker("aws_access_key_id"), "aws_access_key_id"},
		{"/Dockerfile", "Exposed Dockerfile (build secrets, image details)", "low",
			marker("FROM "), "FROM instruction"},
		{"/docker-compose.yml", "Exposed docker-compose file (service topology)", "medium",
			yamlFile, "compose YAML"},
		{"/server-status", "Apache server-status page enabled", "medium",
			marker("Apache Server Status"), "Apache Server Status"},
		{"/server-status?auto", "Apache server-status (machine readable)", "medium",
			marker("Total Accesses"), "Total Accesses"},
		{"/server-info", "Apache server-info page enabled", "medium",
			marker("Apache Server Information"), "Apache Server Information"},
		{"/phpinfo.php", "phpinfo() page exposed", "high", rx(phpinfoTag), "phpinfo() output"},
		{"/info.php", "phpinfo() page exposed", "high", rx(phpinfoTag), "phpinfo() output"},
		{"/test.php", "Test PHP page exposed (may run phpinfo)", "medium", rx(phpinfoTag), "phpinfo() output"},
		{"/debug.php", "Debug page exposed", "medium",
			func(b []byte, h http.Header) bool { return phpinfoTag.Match(b) || contains(b, "DEBUG") },
			"debug output"},
		{"/adminer.php", "Adminer database client exposed", "high", marker("adminer"), "Adminer UI"},
		{"/actuator/env", "Spring Boot Actuator env endpoint exposed", "high",
			marker("propertySources"), "propertySources JSON"},
		{"/actuator/heapdump", "Spring Boot heap dump exposed (memory secrets)", "critical",
			func(b []byte, h http.Header) bool { return len(b) > 512 && !htmlTag.Match(b) }, "binary heap dump"},
		{"/actuator/health", "Spring Boot Actuator health endpoint exposed", "low",
			marker("\"status\""), "\"status\" JSON"},
		{"/telescope", "Laravel Telescope debug dashboard exposed", "high",
			marker("Telescope"), "Telescope UI"},
		{"/storage/logs/laravel.log", "Laravel log file exposed", "high",
			func(b []byte, h http.Header) bool { return contains(b, "production.ERROR") || contains(b, "local.ERROR") },
			"Laravel log lines"},
		{"/.well-known/security.txt", "security.txt present (informational)", "info",
			marker("Contact:"), "Contact: field"},
		{"/crossdomain.xml", "Permissive crossdomain.xml", "medium",
			marker("allow-access-from"), "allow-access-from"},
		{"/elmah.axd", "ELMAH error log exposed", "high", marker("Error Log"), "ELMAH UI"},
		{"/trace.axd", "ASP.NET trace viewer exposed", "medium", marker("Application Trace"), "trace viewer"},
	}
}

// --------------------------------------------------------------------- probe
type probe struct {
	status int
	length int
	hash   uint64
	body   []byte
	dur    float64
	err    error
}

func fetch(client *http.Client, rawURL string) probe {
	start := time.Now()
	p := probe{}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		p.err = err
		return p
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		p.err = err
		p.dur = float64(time.Since(start).Microseconds()) / 1000.0
		return p
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	p.status = resp.StatusCode
	p.body = body
	p.length = len(body)
	h := fnv.New64a()
	_, _ = h.Write(compact(body)[:min(len(compact(body)), 2048)])
	p.hash = h.Sum64()
	p.dur = float64(time.Since(start).Microseconds()) / 1000.0
	return p
}

// compact strips digits/whitespace so timestamps and request ids do not defeat
// soft-404 fingerprinting.
func compact(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			continue
		case c == ' ' || c == '\n' || c == '\r' || c == '\t':
			continue
		default:
			out = append(out, c)
		}
	}
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func randPath() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 14)
	for i := range b {
		b[i] = alphabet[rand.Intn(len(alphabet))]
	}
	return "/wms-" + string(b)
}

func main() {
	ctx := context{Threads: 16, Timeout: 8}
	argTarget := ""
	if len(os.Args) > 1 {
		argTarget = os.Args[1]
	}
	stat, _ := os.Stdin.Stat()
	if stat != nil && (stat.Mode()&os.ModeCharDevice) == 0 {
		raw, _ := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
		if len(raw) > 0 && strings.Contains(string(raw), "{") {
			_ = json.Unmarshal(raw, &ctx)
		}
	}
	target := ctx.Target
	if target == "" {
		target = argTarget
	}
	if target == "" {
		emit(payload{Module: "pathfinder", OK: false, Error: "no target supplied"})
		os.Exit(2)
	}
	if ctx.Threads < 1 || ctx.Threads > maxPerHost {
		ctx.Threads = 16
	}
	if ctx.Timeout <= 0 || ctx.Timeout > 120 {
		ctx.Timeout = 8
	}

	base, err := url.Parse(target)
	if err != nil || base.Host == "" {
		emit(payload{Module: "pathfinder", OK: false, Target: target, Error: "invalid target URL"})
		os.Exit(2)
	}
	base.Path = "/"
	base.RawQuery = ""
	base.Fragment = ""

	client := &http.Client{
		Timeout: time.Duration(ctx.Timeout * float64(time.Second)),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // a redirect means "not exposed"
		},
		Transport: &http.Transport{
			MaxIdleConns:        64,
			MaxConnsPerHost:     ctx.Threads,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: time.Duration(ctx.Timeout * float64(time.Second)),
			DisableKeepAlives:   false,
		},
	}

	// graceful ctrl-c
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	// 1. soft-404 baseline
	baselines := make([]probe, 0, 2)
	for i := 0; i < 2; i++ {
		u := *base
		u.Path = randPath()
		baselines = append(baselines, fetch(client, u.String()))
	}
	softStatus := 0
	softHash := uint64(0)
	softLen := -1
	for _, b := range baselines {
		if b.status == 200 {
			softStatus = 200
			softHash = b.hash
			softLen = b.length
			break
		}
	}

	specs := paths()
	jobs := make(chan pathSpec)
	results := make(chan result, len(specs))
	var wg sync.WaitGroup
	var mu sync.Mutex
	seenHashes := map[uint64]string{}

	for i := 0; i < ctx.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for spec := range jobs {
				u := *base
				u.Path = spec.Path
				if idx := strings.Index(spec.Path, "?"); idx >= 0 {
					u.Path = spec.Path[:idx]
					u.RawQuery = spec.Path[idx+1:]
				}
				p := fetch(client, u.String())
				r := result{
					Path: spec.Path, Status: p.status, Length: p.length,
					Severity: spec.Severity, Title: spec.Desc, URL: u.String(),
					Category: "exposure", Group: "paths", Duration: p.dur,
				}
				if p.err != nil || p.status != 200 {
					results <- r
					continue
				}
				// soft-404?
				if softStatus == 200 && (p.hash == softHash ||
					(softLen > 0 && abs(p.length-softLen) < softLen/10)) {
					r.Evidence = "response identical to random-path baseline (soft 404)"
					results <- r
					continue
				}
				if spec.Confirm != nil && !spec.Confirm(p.body, nil) {
					r.Evidence = "HTTP 200 but content does not match " + spec.Marker
					results <- r
					continue
				}
				mu.Lock()
				if prev, dup := seenHashes[p.hash]; dup && p.length > 400 {
					mu.Unlock()
					r.Evidence = "duplicate of " + prev
					results <- r
					continue
				}
				seenHashes[p.hash] = spec.Path
				mu.Unlock()

				r.Exposed = true
				r.Evidence = fmt.Sprintf("HTTP 200, %d bytes, content matches %s",
					p.length, spec.Marker)
				results <- r
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, s := range specs {
			select {
			case jobs <- s:
			case <-sigs:
				return
			}
		}
	}()
	wg.Wait()
	close(results)

	all := make([]result, 0, len(specs))
	exposed := make([]result, 0)
	for r := range results {
		all = append(all, r)
		if r.Exposed {
			exposed = append(exposed, r)
		}
	}
	sort.Slice(exposed, func(i, j int) bool { return exposed[i].Path < exposed[j].Path })

	findings := make([]map[string]interface{}, 0, len(exposed))
	for _, r := range exposed {
		findings = append(findings, map[string]interface{}{
			"id":          "PATH-" + strings.TrimPrefix(strings.ToUpper(strings.ReplaceAll(r.Path, "/", "-")), "-"),
			"title":       r.Title + " (" + r.Path + ")",
			"severity":    r.Severity,
			"category":    "exposure",
			"url":         r.URL,
			"evidence":    r.Evidence,
			"remediation": "Remove the file from the web root, deny it in the server config, and rotate any secret it contained.",
			"reference":   "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration",
			"cwe":         "CWE-538",
			"cvss":        7.5,
			"module":      "pathfinder",
		})
	}

	emit(payload{
		Module: "pathfinder", OK: true, Target: base.String(),
		Data: map[string]interface{}{
			"probed":           len(all),
			"exposed":          len(exposed),
			"soft404_detected": softStatus == 200,
			"threads":          ctx.Threads,
			"results":          all,
		},
		Findings: findings,
	})
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func emit(p payload) {
	b, err := json.Marshal(p)
	if err != nil {
		fmt.Println(`{"module":"pathfinder","ok":false,"error":"json marshal failed"}`)
		return
	}
	fmt.Println(string(b))
}
