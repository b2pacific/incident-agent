package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/b2pacific/incident-agent/internal/redact"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// MaxOutput bounds one tool result, in bytes.
const MaxOutput = 12000

// Tool is one operation offered to a model.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
	run         func(ctx context.Context, in json.RawMessage) (string, error)
}

// Toolbox runs tools against one set of sources.
type Toolbox struct {
	src    telemetry.Sources
	ledger *Ledger
	tools  []Tool
	onset  time.Time // first workload alert, or the middle of the period
	alert  bool      // onset is a real alert
	// healthy is when the period to compare with ends. Alerts fire minutes
	// after a fault begins, so it lies before the onset.
	healthy time.Time
	told    bool // onset comes from whoever asked, not from the alerts

	mu   sync.Mutex
	down map[string]string // sources whose last read failed, and why
}

// saw notes whether a source could be read, and tells the model how to go on if
// not.
func (b *Toolbox) saw(source string, err error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err == nil {
		delete(b.down, source)
		return nil
	}
	if errors.Is(err, context.Canceled) { // the investigation ended, not the source
		return err
	}
	if b.down == nil {
		b.down = map[string]string{}
	}
	b.down[source] = oneLine(redact.Text(plain(err.Error())), 300)
	return fmt.Errorf("%w\nThe %s could not be read. That says nothing about the incident. Go on with the other tools, and say in your answer what you could not check", err, source)
}

// Down lists the sources that failed when they were last read.
func (b *Toolbox) Down() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, k := range sortedKeys(b.down) {
		out = append(out, k+" ("+b.down[k]+")")
	}
	return out
}

// New offers a tool for each available signal.
func New(ctx context.Context, src telemetry.Sources, ledger *Ledger) (*Toolbox, error) {
	b := &Toolbox{src: src, ledger: ledger}
	if err := b.findOnset(ctx); err != nil {
		return nil, err
	}
	if src.Alerts != nil {
		b.add("list_alerts", "List alerts grouped by name and subject, with when each began. Start here.",
			b.listAlerts, props{"start": timeProp, "end": timeProp})
	}
	if src.Events != nil {
		b.add("search_events", "Search Kubernetes events, grouped by object and reason, with counts and first and last times.",
			b.searchEvents, props{"namespace": str("Exact namespace"), "kind": str("Object kind, such as Pod"), "name": str("Part of the object name"),
				"reason": str("Part of the reason, such as BackOff"), "warnings_only": boolean("Only warnings. Leave false when looking for changes, which are Normal events"), "start": timeProp, "end": timeProp})
	}
	if src.Objects != nil {
		b.add("list_objects", "List Kubernetes objects with a one-line status. Without a kind, counts objects by kind and namespace.",
			b.withGaps(b.listObjects), props{"namespace": str("Exact namespace"), "kind": str("Object kind, such as Deployment"), "name": str("Part of the name")})
		b.add("get_object", "Show the manifest of one Kubernetes object as last seen, without server bookkeeping. Secrets are masked.",
			b.getObject, props{"entity": str("namespace/Kind/name; use cluster as the namespace of cluster-scoped objects")}, "entity")
		b.add("object_changes", "Show what was created, deleted or edited, with field-level before and after values. For Deployments, a ROLLOUT line compares the pod templates of two revisions. The best tool for finding a change that caused an incident.",
			b.withGaps(b.objectChanges), props{"namespace": str("Exact namespace"), "kind": str("Object kind"), "name": str("Part of the name"), "include_status": boolean("Also show changes to status fields"), "start": timeProp, "end": timeProp})
		b.add("related_objects", "Show how one object connects to others: owners, children, services that select it, config it mounts, and the policies, quotas and autoscalers that affect it.",
			b.withGaps(b.relatedObjects), props{"entity": str("namespace/Kind/name")}, "entity")
	}
	if src.Logs != nil {
		b.add("search_logs", "Search logs. Similar lines are grouped into patterns with counts before and after the incident began. Set raw for individual lines.",
			b.searchLogs, props{"service": str("Exact service name"), "pod": str("Part of the pod name"), "contains": str("Text the line contains, any case"),
				"min_severity": enum("Lowest severity", "warn", "error"), "raw": boolean("Show single lines, oldest first"), "start": timeProp, "end": timeProp})
	}
	if src.Traces != nil {
		b.add("service_map", "Show calls between services from traces: call count, error rate and p95 latency before and after the incident began.",
			b.serviceMap, props{"service": str("Only edges touching this service"), "split": str("Time that separates before from after. Defaults to shortly before the first alert")})
		b.add("trace_errors", "Group failing traces by the deepest span that failed, which is usually closest to the cause.",
			b.traceErrors, props{"service": str("Only failures whose deepest span is in this service"), "start": timeProp, "end": timeProp})
	}
	if src.Metrics != nil {
		p := props{"target": str("Pod or service name, or part of it"), "metric": str("Part of the metric name, such as memory or cpu"),
			"points": boolean("Show samples over time and not just a before and after summary"), "split": str("Time that separates before from after. Defaults to shortly before the first alert"), "start": timeProp, "end": timeProp}
		b.add("query_metrics", "Compare metrics of a pod or service before and after the incident began. Counters are shown as rates per second. Biggest changes first.",
			b.queryMetrics, p, "target")
		if _, ok := src.Metrics.(telemetry.PromQLSource); ok {
			b.add("run_promql", "Run a PromQL range query, for questions query_metrics cannot answer.",
				b.runPromQL, props{"expr": str("PromQL expression"), "start": timeProp, "end": timeProp}, "expr")
		}
	}
	if src.Commits != nil {
		b.add("list_commits", "List recent commits in the watched code and config repositories, newest first.",
			b.listCommits, props{"start": timeProp, "end": timeProp})
		b.add("show_commit", "Show the patch of one commit.", b.showCommit, props{"repo": str("Repository name as listed"), "hash": str("Commit hash")}, "repo", "hash")
	}
	if src.Profiles != nil {
		b.add("capture_profile", "Capture a Go pprof profile from a running service and show its most expensive functions and call paths. Targets: "+strings.Join(src.Profiles.Targets(), ", "),
			b.captureProfile, props{"target": enum("Service", src.Profiles.Targets()...), "kind": enum("Profile kind", "cpu", "heap", "goroutine")}, "target", "kind")
	}
	if len(src.Past) > 0 {
		b.add(pastTool, "Show earlier investigations of this alert and causes that people confirmed. Incidents often repeat, so look here early. An earlier cause is a lead to test, not evidence.",
			b.pastIncidents, props{"contains": str("Text in the title, cause or note, such as a service name")})
	}
	b.add("read_evidence", "Read an earlier tool result again by its ID.", b.readEvidence, props{"id": str("Such as E3")}, "id")
	return b, nil
}

// Tools lists the tools on offer.
func (b *Toolbox) Tools() []Tool { return b.tools }

// Sources returns what the toolbox reads.
func (b *Toolbox) Sources() telemetry.Sources { return b.src }

// Onset is when the first alert that concerns a workload began.
func (b *Toolbox) Onset() time.Time { return b.onset }

// Timing tells a model when the incident began, as far as is known.
func (b *Toolbox) Timing() string {
	first := "No workload alert began in this period."
	b.mu.Lock()
	_, blind := b.down["alerts"]
	b.mu.Unlock()
	switch {
	case b.told:
		first = "The first alert was reported to have begun at " + clock(b.onset) + "."
	case b.alert:
		first = "First workload alert: " + clock(b.onset) + "."
	case blind:
		first = "The alerts could not be read, so it is not known when the incident began."
	}
	return first + " Tools compare before and after " + clock(b.healthy) + " unless you choose another time, because alerts fire later than the fault."
}

// Call runs a tool and records its result. The text is ready for the model. A
// failed call is reported in the text and is not evidence.
func (b *Toolbox) Call(ctx context.Context, by, name string, in json.RawMessage) (text string, isError bool) {
	return b.Start(ctx, by, name, in)()
}

// Start runs a tool and returns a function that records the result. Calls that
// run at the same time can so be recorded in a fixed order, which gives the
// same evidence IDs every time a recorded investigation is replayed.
func (b *Toolbox) Start(ctx context.Context, by, name string, in json.RawMessage) func() (text string, isError bool) {
	fixed := func(s string, isErr bool) func() (string, bool) { return func() (string, bool) { return s, isErr } }
	for _, t := range b.tools {
		if t.Name != name {
			continue
		}
		if len(bytes.TrimSpace(in)) == 0 || string(in) == "null" {
			in = json.RawMessage("{}")
		}
		out, err := t.run(ctx, in)
		if err != nil {
			return fixed(redact.Text(plain("Error: "+err.Error())), true)
		}
		out = redact.Text(plain(out))
		if name == "read_evidence" { // was clipped when it was recorded
			return fixed(out, false)
		}
		out = clip(out, MaxOutput)
		return func() (string, bool) {
			e := b.ledger.Add(by, name, in, out)
			return "[evidence " + e.ID + "]\n" + out, false
		}
	}
	return fixed(fmt.Sprintf("Error: there is no tool named %q", name), true)
}

// HasEntity reports whether an entity is known. Without an object inventory, or
// while it cannot be read, a name seen in the evidence counts.
func (b *Toolbox) HasEntity(ctx context.Context, e telemetry.Entity) (bool, error) {
	if b.src.Objects != nil {
		ok, err := b.inventory(ctx, e)
		if b.saw("objects", err) == nil {
			return ok, nil
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
	}
	for _, ev := range b.ledger.All() {
		if ev.Tool != pastTool && strings.Contains(normalise(ev.Output), strings.ToLower(e.Name)) {
			return true, nil
		}
	}
	return false, nil
}

func (b *Toolbox) inventory(ctx context.Context, e telemetry.Entity) (bool, error) {
	ns := e.Namespace
	if ns == telemetry.ClusterScope {
		ns = ""
	}
	if strings.EqualFold(e.Kind, "Namespace") { // recordings often lack the namespace itself
		objs, err := b.src.Objects.Objects(ctx, telemetry.ObjectQuery{Namespace: e.Name})
		return len(objs) > 0, err
	}
	objs, err := b.src.Objects.Objects(ctx, telemetry.ObjectQuery{Kind: e.Kind, Name: e.Name, Exact: true})
	if err != nil {
		return false, err
	}
	for _, o := range objs {
		if o.Entity.Namespace == ns {
			return true, nil
		}
	}
	if b.src.Events == nil {
		return false, nil
	}
	evs, err := b.src.Events.Events(ctx, telemetry.EventQuery{Namespace: ns, Kind: e.Kind, Name: e.Name})
	if err != nil {
		return false, err
	}
	for _, ev := range evs {
		if ev.Object.Name == e.Name {
			return true, nil
		}
	}
	return false, nil
}

// noise lists alerts that say nothing about a workload: heartbeats, and
// control-plane targets that managed clusters never expose.
var noise = map[string]bool{
	"Watchdog": true, "InfoInhibitor": true, "KubeControllerManagerDown": true, "KubeSchedulerDown": true,
	"KubeProxyDown": true, "etcdInsufficientMembers": true, "etcdMembersDown": true, "TargetDown": true,
	"PrometheusNotConnectedToAlertmanagers": true, "KubeClientCertificateExpiration": true,
}

func (b *Toolbox) findOnset(ctx context.Context) error {
	if b.src.Alerts != nil {
		alerts, err := b.src.Alerts.Alerts(ctx, b.src.Window)
		if err != nil {
			s := b.src
			alone := s.Events == nil && s.Objects == nil && s.Logs == nil && s.Traces == nil && s.Commits == nil && s.Profiles == nil
			if ctx.Err() != nil || alone { // metrics come from the same server
				return fmt.Errorf("read alerts: %w", err)
			}
			_ = b.saw("alerts", err) // an outage of one source is no reason to ignore the others
		}
		for _, a := range alerts {
			// An alert older than the data has no "before" to compare with.
			if !noise[a.Name] && a.ActiveAt.After(b.src.Window.Start) && !strings.EqualFold(a.Labels["severity"], "info") && (b.onset.IsZero() || a.ActiveAt.Before(b.onset)) {
				b.onset, b.alert = a.ActiveAt, true
			}
		}
	}
	w := b.src.Window
	if t := b.src.Began; !b.alert && t.After(w.Start) && t.Before(w.End) {
		b.onset, b.alert, b.told = t, true, true
	}
	if !b.alert { // compare halves
		b.onset = w.Start.Add(w.End.Sub(w.Start) / 2)
		b.healthy = b.onset
		return nil
	}
	b.healthy = b.onset.Add(-min(5*time.Minute, b.onset.Sub(w.Start)/4))
	return nil
}

type props map[string]map[string]any

func str(d string) map[string]any     { return map[string]any{"type": "string", "description": d} }
func boolean(d string) map[string]any { return map[string]any{"type": "boolean", "description": d} }
func enum(d string, v ...string) map[string]any {
	return map[string]any{"type": "string", "description": d, "enum": v}
}

var timeProp = str("Time such as 2025-12-15T17:30:00Z, or 17:30 for the time closest to the incident (UTC)")

func (b *Toolbox) add(name, desc string, run func(context.Context, json.RawMessage) (string, error), p props, required ...string) {
	if required == nil {
		required = []string{}
	}
	b.tools = append(b.tools, Tool{Name: name, Description: desc, run: run, Schema: map[string]any{
		"type": "object", "properties": p, "required": required, "additionalProperties": false,
	}})
}

// decode reads tool input strictly: a misspelled filter must not be ignored,
// because the model would then misread the result.
func decode[T any](in json.RawMessage) (T, error) {
	var v T
	d := json.NewDecoder(bytes.NewReader(in))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return v, fmt.Errorf("invalid input: %w", err)
	}
	return v, nil
}

type span struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

func (b *Toolbox) window(s span) (telemetry.Window, error) {
	w := b.src.Window
	if s.Start != "" {
		t, err := b.time(s.Start)
		if err != nil {
			return w, err
		}
		w.Start = t
	}
	if s.End != "" {
		t, err := b.time(s.End)
		if err != nil {
			return w, err
		}
		w.End = t
	}
	if w.End.Before(w.Start) {
		return w, errors.New("end is before start")
	}
	return w, nil
}

func (b *Toolbox) time(s string) (time.Time, error) {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), nil
		}
	}
	for _, l := range []string{"15:04:05", "15:04"} {
		if t, err := time.Parse(l, strings.TrimSuffix(s, "Z")); err == nil {
			d := b.onset.UTC()
			at := time.Date(d.Year(), d.Month(), d.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
			if !b.src.Window.Contains(at) { // the period may cross midnight
				for _, other := range []time.Time{at.AddDate(0, 0, -1), at.AddDate(0, 0, 1)} {
					if other.Sub(b.onset).Abs() < at.Sub(b.onset).Abs() {
						at = other
					}
				}
			}
			return at, nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot read time %q; use 2025-12-15T17:30:00Z or 17:30", s)
}

func (b *Toolbox) split(s string) (time.Time, error) {
	if s == "" {
		return b.healthy, nil
	}
	return b.time(s)
}

// reControl matches terminal colours, also when written as JSON, and characters
// that do not print. They would hide a credential from the filter, act on the
// terminal of the reader, and stop a correct quote from matching.
var reControl = regexp.MustCompile(`(?:\x1b|\\u001[bB])\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\n]*(?:\x07|\x1b\\)|[\x00-\x08\x0b-\x1f\x7f-\x{9f}]`)

func plain(s string) string {
	return reControl.ReplaceAllString(strings.ReplaceAll(s, "\r", " "), "")
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := strings.LastIndexByte(s[:n], '\n')
	if cut < n/2 {
		cut = n
	}
	return strings.ToValidUTF8(s[:cut], "") + fmt.Sprintf("\n[%d more bytes not shown; narrow the query]", len(s)-cut)
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

func clock(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
