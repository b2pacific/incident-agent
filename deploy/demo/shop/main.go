// Command shop is a tiny web shop with faults that can be switched on. ROLE
// selects which of its services a process plays. It sends logs to Loki, traces
// to Jaeger over OTLP/HTTP and serves Prometheus metrics and pprof, using only
// the standard library, so that the demo adds nothing to the agent's module.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	_ "net/http/pprof" // #nosec G108 -- the demo profiles itself, on a private network
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	role   = os.Getenv("ROLE")
	client = &http.Client{Timeout: 5 * time.Second}
)

// settings are read from CONFIG again and again, like a mounted ConfigMap.
type settings struct {
	mu sync.RWMutex
	m  map[string]string
}

func (s *settings) load(path string) {
	f, err := os.Open(path) // #nosec G304 G703 -- set by the compose file
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	m := map[string]string{}
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			m[k] = v
		}
	}
	s.mu.Lock()
	s.m = m
	s.mu.Unlock()
}

func (s *settings) get(k string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.m[k]
}

var conf settings

// post sends JSON and drops it on failure: telemetry must not stop the shop.
func post(url string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(b)) // #nosec G704 -- set by the compose file
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req) // #nosec G704 -- set by the compose file
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

var logs = make(chan [2]string, 1000)

func logf(level, format string, a ...any) {
	select {
	case logs <- [2]string{level, fmt.Sprintf(format, a...)}:
	default:
	}
}

func shipLogs(url string) {
	for l := range logs {
		log.Print(l[0], " ", l[1])
		post(url+"/loki/api/v1/push", map[string]any{"streams": []any{map[string]any{
			"stream": map[string]string{"service_name": role, "level": l[0], "detected_level": l[0]},
			"values": [][]string{{strconv.FormatInt(time.Now().UnixNano(), 10), l[1]}},
		}}})
	}
}

type kv = map[string]any

func attr(k, v string) kv { return kv{"key": k, "value": kv{"stringValue": v}} }

func id(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// traced runs f inside a span. kind is 2 for servers and 3 for clients.
func traced(parent, name string, kind int, f func(header string) error) error {
	trace, up := id(16), ""
	if p := strings.Split(parent, "-"); len(p) == 4 {
		trace, up = p[1], p[2]
	}
	span, start := id(8), time.Now()
	err := f("00-" + trace + "-" + span + "-01")
	status := kv{}
	if err != nil {
		status = kv{"code": 2, "message": err.Error()}
	}
	go post(os.Getenv("OTLP_URL")+"/v1/traces", kv{"resourceSpans": []any{kv{
		"resource": kv{"attributes": []any{attr("service.name", role)}},
		"scopeSpans": []any{kv{"spans": []any{kv{
			"traceId": trace, "spanId": span, "parentSpanId": up, "name": name, "kind": kind, "status": status,
			"startTimeUnixNano": strconv.FormatInt(start.UnixNano(), 10), "endTimeUnixNano": strconv.FormatInt(time.Now().UnixNano(), 10),
		}}}},
	}}})
	return err
}

func call(ctx context.Context, header, service, path string) error {
	return traced(header, "GET "+service+path, 3, func(h string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+service+":8080"+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("traceparent", h)
		resp, err := client.Do(req) // #nosec G704 -- fixed service names
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 500 {
			return fmt.Errorf("%s returned %s", service, resp.Status)
		}
		return nil
	})
}

// cart works with a database whose connections are the scarce resource.
var inUse = make(chan struct{}, 1000)

func cart(ctx context.Context, _ string) error {
	size, err := strconv.Atoi(conf.get("DB_POOL_SIZE"))
	if err != nil {
		return errors.New("DB_POOL_SIZE is not a number")
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for len(inUse) >= size {
		if time.Now().After(deadline) {
			return fmt.Errorf("database connection pool exhausted: %d of %d connections in use, waited 300ms", len(inUse), size)
		}
		time.Sleep(5 * time.Millisecond)
	}
	inUse <- struct{}{}
	defer func() { <-inUse }()
	select {
	case <-time.After(200 * time.Millisecond): // the query
	case <-ctx.Done():
	}
	return nil
}

var (
	page   = strings.Repeat("buy shoes and socks today with free delivery ", 400)
	phrase = regexp.MustCompile("shoes")
)

// busy limits how many requests ads works on at a time.
var busy = make(chan struct{}, 4)

// ads picks advertisements. The "phrases" matcher compiles its patterns for
// every request, a mistake that only a profile shows directly.
func ads(context.Context, string) error {
	if conf.get("AD_MATCHER") == "phrases" {
		select {
		case busy <- struct{}{}:
			defer func() { <-busy }()
			return matchPhrases()
		case <-time.After(1500 * time.Millisecond):
			return errors.New("too many requests are waiting")
		}
	}
	phrase.FindAllStringIndex(page, -1)
	return nil
}

func matchPhrases() error {
	start := time.Now()
	for i := range 60 {
		re, err := regexp.Compile(fmt.Sprintf(`(?i)(\w+\s+){0,3}(shoes|socks|offer%d)(\s+\w+){0,3}`, i))
		if err != nil {
			return err
		}
		re.FindAllStringIndex(page, -1)
	}
	if d := time.Since(start); d > time.Second {
		logf("warn", "slow response: choosing ads took %s", d.Round(time.Millisecond))
	}
	return nil
}

func frontend(ctx context.Context, h string) error {
	if err := call(ctx, h, "ads", "/ads"); err != nil {
		logf("warn", "page shown without ads: %v", err)
	}
	return call(ctx, h, "cart", "/cart")
}

type metrics struct {
	mu      sync.Mutex
	count   map[int]int
	buckets []int
	sum     float64
}

var bounds = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

func (m *metrics) observe(code int, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.count[code]++
	m.sum += d.Seconds()
	for i, b := range bounds {
		if d.Seconds() <= b {
			m.buckets[i]++
		}
	}
}

func (m *metrics) serve(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	codes, total := make([]int, 0, len(m.count)), 0
	for c, n := range m.count {
		codes = append(codes, c)
		total += n
	}
	sort.Ints(codes)
	var b strings.Builder
	b.WriteString("# TYPE http_requests_total counter\n")
	for _, c := range codes {
		fmt.Fprintf(&b, "http_requests_total{code=\"%d\"} %d\n", c, m.count[c])
	}
	b.WriteString("# TYPE http_request_duration_seconds histogram\n")
	for i, x := range bounds {
		fmt.Fprintf(&b, "http_request_duration_seconds_bucket{le=\"%g\"} %d\n", x, m.buckets[i])
	}
	fmt.Fprintf(&b, "http_request_duration_seconds_bucket{le=\"+Inf\"} %d\nhttp_request_duration_seconds_sum %g\nhttp_request_duration_seconds_count %d\n", total, m.sum, total)
	if role == "cart" {
		fmt.Fprintf(&b, "# TYPE db_connections_in_use gauge\ndb_connections_in_use %d\n", len(inUse))
	}
	_, _ = io.WriteString(w, b.String())
}

// load sends a steady stream of customers.
func load() {
	for range time.Tick(60 * time.Millisecond) {
		go func() {
			if err := call(context.Background(), "", "frontend", "/"); err != nil {
				log.Print(err)
			}
		}()
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "health" {
		return
	}
	if role == "load" {
		role = "customers"
		load()
	}
	work := map[string]func(context.Context, string) error{"frontend": frontend, "cart": cart, "ads": ads}[role]
	if work == nil {
		log.Fatalf("unknown ROLE %q", role)
	}
	path := os.Getenv("CONFIG")
	conf.load(path)
	go func() {
		for range time.Tick(2 * time.Second) {
			conf.load(path)
		}
	}()
	go shipLogs(os.Getenv("LOKI_URL"))
	m := &metrics{count: map[int]int{}, buckets: make([]int, len(bounds))}
	http.HandleFunc("/metrics", m.serve)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		start, code := time.Now(), http.StatusOK
		if err := traced(r.Header.Get("traceparent"), "GET "+r.URL.Path, 2, func(h string) error { return work(r.Context(), h) }); err != nil {
			code = http.StatusServiceUnavailable
			logf("error", "%v", err)
			http.Error(w, err.Error(), code)
		}
		m.observe(code, time.Since(start))
	})
	logf("info", "%s started", role)
	srv := &http.Server{Addr: ":8080", ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
