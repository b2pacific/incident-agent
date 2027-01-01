// Package server starts investigations when Alertmanager reports an alert, and
// shows the results.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/redact"
	"github.com/b2pacific/incident-agent/internal/report"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Config sets up a Server. Zero values select defaults.
type Config struct {
	Token       string        // required; protects everything but /healthz
	Dir         string        // where investigations are kept
	Workers     int           // investigations at the same time, default 1
	Queue       int           // investigations that may wait, default 20
	Lookback    time.Duration // telemetry to read before the first alert, default 1h
	Settle      time.Duration // wait before starting, so that evidence can arrive
	Cooldown    time.Duration // ignore repeats of an alert group for this long, default 30m
	Timeout     time.Duration // for one investigation, default 20m
	Keep        time.Duration // delete finished investigations after this long, at least 24h; 0 keeps them
	DailyCost   float64       // stop starting investigations after this many US dollars in 24 hours; 0 means no limit
	SlackURL    string        // incoming webhook; empty turns it off
	ExternalURL string        // address of this server, for links in messages
	Log         *slog.Logger
	Investigate func(ctx context.Context, j Job) (*agent.Result, error)
}

// Job is one incident to investigate.
type Job struct {
	Name   string
	Window telemetry.Window
	Began  time.Time // the first alert
	Past   []telemetry.PastIncident
}

// States of a run.
const (
	queued  = "queued"
	running = "running"
	done    = "done"
	failed  = "failed"
)

// Run is one investigation as stored on disk.
type Run struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Group    string    `json:"group"`
	Alerts   []string  `json:"alerts,omitempty"` // names with the labels that say what they are about
	State    string    `json:"state"`
	Error    string    `json:"error,omitempty"`
	Answer   string    `json:"answer,omitempty"`
	Summary  string    `json:"summary,omitempty"`
	Verdict  string    `json:"verdict,omitempty"` // right or wrong, from a person
	Note     string    `json:"note,omitempty"`    // from the same person
	Cost     float64   `json:"cost_usd"`
	Created  time.Time `json:"created"`
	Finished time.Time `json:"finished"`
	First    time.Time `json:"first_alert"`
}

// Server is an http.Handler that owns a queue of investigations.
type Server struct {
	cfg Config
	mux *http.ServeMux
	// A browser that knows the password sends it along with forms on other
	// sites too. Requests from programs are not affected.
	cross *http.CrossOriginProtection
	queue chan string

	mu      sync.Mutex
	runs    map[string]*Run
	metrics counters
}

type counters struct{ webhooks, rejected, duplicates, overBudget, found, insufficient, failed, slackErrors int }

// New loads earlier investigations. Those that were cut off are marked as
// failed, so that the next notification for the alert starts a new one.
func New(cfg Config) (*Server, error) {
	if len(cfg.Token) < 16 {
		return nil, errors.New("the server token must have at least 16 characters")
	}
	if cfg.Keep != 0 && cfg.Keep < 24*time.Hour { // the daily cost is added up from stored runs
		return nil, errors.New("investigations must be kept for at least 24 hours")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.Lookback, time.Hour)
	def(&cfg.Cooldown, 30*time.Minute)
	def(&cfg.Timeout, 20*time.Minute)
	cfg.Workers, cfg.Queue = max(1, cfg.Workers), max(1, cfg.Queue)
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	runs, err := loadRuns(cfg.Dir)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, queue: make(chan string, cfg.Queue), runs: runs, mux: http.NewServeMux(), cross: http.NewCrossOriginProtection()}
	for _, r := range runs {
		if r.State == queued || r.State == running {
			r.State, r.Error, r.Finished = failed, "The server stopped before this finished.", time.Now().UTC()
			if err := saveRun(cfg.Dir, r); err != nil {
				return nil, err
			}
		}
	}
	s.prune()
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	s.mux.Handle("POST /webhook/alertmanager", s.auth(s.webhook))
	s.mux.Handle("GET /{$}", s.auth(s.index))
	s.mux.Handle("GET /investigations/{id}", s.auth(s.page))
	s.mux.Handle("POST /investigations/{id}/review", s.auth(s.review))
	s.mux.Handle("GET /api/investigations/{id}", s.auth(s.file("result.json", "application/json")))
	s.mux.Handle("GET /metrics", s.auth(s.serveMetrics))
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	s.cross.Handler(s.mux).ServeHTTP(w, r)
}

// auth accepts the token as a bearer token, or as the password of basic
// authentication so that a browser can ask for it.
func (s *Server) auth(next http.HandlerFunc) http.Handler {
	want := sha256.Sum256([]byte(s.cfg.Token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			_, got, _ = r.BasicAuth()
		}
		sum := sha256.Sum256([]byte(got))
		if subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="incident-agent"`)
			http.Error(w, "a token is required", http.StatusUnauthorized)
			return
		}
		next(w, r)
	})
}

// Work runs investigations until ctx ends.
func (s *Server) Work(ctx context.Context) {
	var wg sync.WaitGroup
	for range s.cfg.Workers {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case id := <-s.queue:
					s.run(ctx, id)
				}
			}
		})
	}
	wg.Wait()
}

type notification struct {
	Status       string            `json:"status"`
	GroupKey     string            `json:"groupKey"`
	CommonLabels map[string]string `json:"commonLabels"`
	Alerts       []struct {
		Status   string            `json:"status"`
		Labels   map[string]string `json:"labels"`
		StartsAt time.Time         `json:"startsAt"`
	} `json:"alerts"`
}

func (s *Server) webhook(w http.ResponseWriter, r *http.Request) {
	s.count(func(c *counters) { c.webhooks++ })
	var n notification
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&n); err != nil {
		http.Error(w, "the body is not an Alertmanager notification", http.StatusBadRequest)
		return
	}
	var first time.Time
	names, subjects := map[string]bool{}, map[string]bool{}
	for _, a := range n.Alerts {
		if a.Status != "firing" {
			continue
		}
		names[a.Labels["alertname"]] = true
		subjects[subject(a.Labels)] = true
		if first.IsZero() || a.StartsAt.Before(first) {
			first = a.StartsAt
		}
	}
	if len(names) == 0 || n.GroupKey == "" {
		reply(w, http.StatusOK, "nothing is firing", "")
		return
	}
	if first.IsZero() { // without a start, the period would begin in the year 1
		first = time.Now()
	}
	run := &Run{ID: newID(), Title: title(names, n.CommonLabels), Group: n.GroupKey, Alerts: slices.Sorted(maps.Keys(subjects)), State: queued, Created: time.Now().UTC(), First: first.UTC()}

	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.recent(n.GroupKey); old != nil {
		s.metrics.duplicates++
		reply(w, http.StatusOK, "already investigated", old.ID)
		return
	}
	if len(s.queue) == cap(s.queue) { // Alertmanager tries again later
		s.metrics.rejected++
		http.Error(w, "the queue is full", http.StatusServiceUnavailable)
		return
	}
	if err := saveRun(s.cfg.Dir, run); err != nil {
		s.cfg.Log.Error("save run", "err", err)
		http.Error(w, "could not store the investigation", http.StatusInternalServerError)
		return
	}
	s.runs[run.ID] = run
	s.queue <- run.ID // cannot block: only this function sends, and it holds the lock
	reply(w, http.StatusAccepted, "queued", run.ID)
}

// recent finds a run that makes another one for the same group pointless.
// Failed runs do not count.
func (s *Server) recent(group string) *Run {
	for _, r := range s.runs {
		if r.Group == group && (r.State == queued || r.State == running || r.State == done && time.Since(r.Finished) < s.cfg.Cooldown) {
			return r
		}
	}
	return nil
}

func reply(w http.ResponseWriter, code int, status, id string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": status, "id": id})
}

// subjectLabels say what an alert is about. Pod names are left out, because
// they change with each rollout.
var subjectLabels = []string{"namespace", "service", "service_name", "job"}

func subject(labels map[string]string) string {
	t := labels["alertname"]
	for _, k := range subjectLabels {
		if v := labels[k]; v != "" {
			t += " " + k + "=" + v
		}
	}
	return t
}

func title(names map[string]bool, labels map[string]string) string {
	l := make([]string, 0, len(names))
	for n := range names {
		l = append(l, n)
	}
	sort.Strings(l)
	t := strings.Join(l, ", ")
	for _, k := range subjectLabels {
		if v := labels[k]; v != "" {
			t += " " + k + "=" + v
		}
	}
	// The title reaches the model, so an alert label must not be able to add
	// lines that look like a prompt.
	t = strings.Join(strings.Fields(redact.Text(t)), " ")
	if len(t) > 200 {
		t = strings.ToValidUTF8(t[:200], "") + "..."
	}
	return t
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b) // never fails
	return time.Now().UTC().Format("20060102-150405-") + hex.EncodeToString(b)
}

// spent adds up the cost of the last 24 hours. The caller holds the lock.
func (s *Server) spent() float64 {
	sum := 0.0
	for _, r := range s.runs {
		if time.Since(r.Finished) < 24*time.Hour {
			sum += r.Cost
		}
	}
	return sum
}

func (s *Server) run(ctx context.Context, id string) {
	s.mu.Lock()
	r := s.runs[id]
	over := s.cfg.DailyCost > 0 && s.spent() >= s.cfg.DailyCost
	wait := time.Until(r.Created.Add(s.cfg.Settle))
	s.mu.Unlock()
	if over {
		s.finish(r, nil, fmt.Errorf("the daily limit of $%.2f is used up", s.cfg.DailyCost), func(c *counters) { c.overBudget++ })
		return
	}
	select {
	case <-ctx.Done():
		return // New marks it as failed
	case <-time.After(wait):
	}
	s.update(r, func() { r.State = running })
	s.cfg.Log.Info("investigation started", "id", id, "title", r.Title)
	c, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	past := s.past(r)
	res, err := s.cfg.Investigate(c, Job{Name: r.Title, Window: telemetry.Window{Start: r.First.Add(-s.cfg.Lookback), End: time.Now().UTC()}, Began: r.First, Past: past})
	if err == nil {
		err = saveResult(s.cfg.Dir, id, res)
	}
	s.finish(r, res, err, func(c *counters) {
		switch {
		case err != nil:
			c.failed++
		case res.Diagnosis.Outcome == agent.Found:
			c.found++
		default:
			c.insufficient++
		}
	})
	s.prune()
	if ctx.Err() == nil && s.cfg.SlackURL != "" { // silence would look like work in progress
		if err := s.notify(ctx, r, res, before(past), err); err != nil {
			s.cfg.Log.Error("notify Slack", "id", id, "err", err)
			s.count(func(c *counters) { c.slackErrors++ })
		}
	}
}

func (s *Server) finish(r *Run, res *agent.Result, err error, f func(*counters)) {
	s.update(r, func() {
		r.State, r.Finished = done, time.Now().UTC()
		if res != nil {
			r.Cost, r.Answer, r.Summary = res.CostUSD, report.Headline(res.Diagnosis), res.Diagnosis.Summary
		}
		if err != nil {
			r.State, r.Error = failed, redact.Text(err.Error())
		}
		f(&s.metrics)
	})
	s.cfg.Log.Info("investigation finished", "id", r.ID, "state", r.State, "answer", r.Answer, "err", r.Error)
}

func (s *Server) update(r *Run, f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
	if err := saveRun(s.cfg.Dir, r); err != nil {
		s.cfg.Log.Error("save run", "id", r.ID, "err", err)
	}
}

// prune deletes investigations that are older than the configured age.
func (s *Server) prune() {
	if s.cfg.Keep == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, r := range s.runs {
		if r.State != done && r.State != failed || time.Since(r.Finished) < s.cfg.Keep {
			continue
		}
		if err := removeRun(s.cfg.Dir, id); err != nil {
			s.cfg.Log.Error("delete old investigation", "id", id, "err", err)
			continue
		}
		delete(s.runs, id)
	}
}

func (s *Server) count(f func(*counters)) {
	s.mu.Lock()
	f(&s.metrics)
	s.mu.Unlock()
}

func (s *Server) index(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	rows := make([]report.Row, 0, len(s.runs))
	for _, r := range s.runs {
		rows = append(rows, report.Row{ID: r.ID, Title: r.Title, State: r.State, Answer: r.Answer, Started: r.Created, Error: r.Error, Verdict: r.Verdict})
	}
	s.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID > rows[j].ID })
	rows = rows[:min(len(rows), 200)]
	var b bytes.Buffer
	if err := report.Index(&b, rows); err != nil {
		s.cfg.Log.Error("render index", "err", err)
		http.Error(w, "could not render the page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b.Bytes())
}

func (s *Server) file(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		run, ok := s.runs[r.PathValue("id")] // a known ID is a safe path
		ok = ok && run.State == done
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		data, err := readFile(s.cfg.Dir, run.ID, name)
		if err != nil {
			s.cfg.Log.Error("read result", "id", run.ID, "err", err)
			http.Error(w, "could not read the result", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(data) // #nosec G705 -- rendered by html/template, or JSON
	}
}

func (s *Server) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	m, waiting, cost := s.metrics, len(s.queue), s.spent()
	checked := map[string]int{}
	for _, r := range s.runs {
		checked[r.Verdict]++
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	p := func(kind, name, help string, v any) {
		base, _, _ := strings.Cut(name, "{")
		if help != "" {
			_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", base, help, base, kind)
		}
		_, _ = fmt.Fprintf(w, "%s %v\n", name, v)
	}
	p("counter", "incident_agent_webhooks_total", "Notifications received.", m.webhooks)
	p("counter", "incident_agent_webhooks_rejected_total", "Notifications refused because the queue was full.", m.rejected)
	p("counter", "incident_agent_webhooks_duplicate_total", "Notifications for an alert group that was already investigated.", m.duplicates)
	p("counter", `incident_agent_investigations_total{outcome="found"}`, "Finished investigations.", m.found)
	p("counter", `incident_agent_investigations_total{outcome="insufficient"}`, "", m.insufficient)
	p("counter", `incident_agent_investigations_total{outcome="failed"}`, "", m.failed)
	p("counter", `incident_agent_investigations_total{outcome="over_budget"}`, "", m.overBudget)
	p("counter", "incident_agent_slack_errors_total", "Messages that could not be sent.", m.slackErrors)
	p("gauge", `incident_agent_reviewed_answers{verdict="right"}`, "Stored answers that a person checked.", checked[telemetry.Right])
	p("gauge", `incident_agent_reviewed_answers{verdict="wrong"}`, "", checked[telemetry.Wrong])
	p("gauge", "incident_agent_queue_length", "Investigations waiting.", waiting)
	p("gauge", "incident_agent_cost_24h_usd", "Model cost of the last 24 hours at list price.", cost)
}
