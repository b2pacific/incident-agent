// Package snapshot reads an incident recorded as files, in the layout used by
// ITBench. Files are parsed on first use and kept in memory.
package snapshot

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// File names inside a snapshot directory.
const (
	eventsFile  = "k8s_events_raw.tsv"
	objectsFile = "k8s_objects_raw.tsv"
	logsFile    = "otel_logs_raw.tsv"
	tracesFile  = "otel_traces_raw.tsv"
	alertsDir   = "alerts"
	metricsDir  = "metrics"
)

// Snapshot implements the telemetry interfaces over a directory.
type Snapshot struct {
	dir     string
	alerts  func() ([]telemetry.Alert, error)
	events  func() ([]telemetry.Event, error)
	objects func() ([]telemetry.Object, error)
	logs    func() ([]telemetry.LogLine, error)
	spans   func() ([]telemetry.Span, error)
}

// Open prepares the snapshot in dir and returns the sources it offers.
func Open(dir string) (telemetry.Sources, error) {
	if st, err := os.Stat(dir); err != nil {
		return telemetry.Sources{}, err
	} else if !st.IsDir() {
		return telemetry.Sources{}, fmt.Errorf("%s is not a directory", dir)
	}
	s := &Snapshot{dir: dir}
	s.alerts = sync.OnceValues(s.loadAlerts)
	s.events = sync.OnceValues(s.loadEvents)
	s.objects = sync.OnceValues(s.loadObjects)
	s.logs = sync.OnceValues(s.loadLogs)
	s.spans = sync.OnceValues(s.loadSpans)

	src := telemetry.Sources{Name: filepath.Base(dir)}
	if s.has(alertsDir) {
		src.Alerts = s
	}
	if s.has(eventsFile) {
		src.Events = s
	}
	if s.has(objectsFile) {
		src.Objects = s
	}
	if s.has(logsFile) {
		src.Logs = s
	}
	if s.has(tracesFile) {
		src.Traces = s
	}
	if s.has(metricsDir) {
		src.Metrics = s
	}
	w, err := s.window()
	if err != nil {
		return telemetry.Sources{}, err
	}
	if w.Start.IsZero() {
		return telemetry.Sources{}, fmt.Errorf("%s holds no alerts, events or objects", dir)
	}
	src.Window = w
	return src, nil
}

func (s *Snapshot) has(name string) bool {
	_, err := os.Stat(filepath.Join(s.dir, name))
	return err == nil
}

// window spans the alerts, events and object observations.
func (s *Snapshot) window() (telemetry.Window, error) {
	var w telemetry.Window
	add := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if w.Start.IsZero() || t.Before(w.Start) {
			w.Start = t
		}
		if t.After(w.End) {
			w.End = t
		}
	}
	alerts, err := s.alerts()
	if err != nil {
		return w, err
	}
	for _, a := range alerts {
		add(a.LastSeen)
	}
	events, err := s.events()
	if err != nil {
		return w, err
	}
	for _, e := range events {
		add(e.Time)
	}
	objects, err := s.objects()
	if err != nil {
		return w, err
	}
	for _, o := range objects {
		add(o.Seen)
	}
	return w, nil
}

// Alerts implements telemetry.AlertSource.
func (s *Snapshot) Alerts(_ context.Context, w telemetry.Window) ([]telemetry.Alert, error) {
	all, err := s.alerts()
	return filter(all, func(a telemetry.Alert) bool {
		return (w.End.IsZero() || !a.ActiveAt.After(w.End)) && (w.Start.IsZero() || !a.LastSeen.Before(w.Start))
	}), err
}

// Events implements telemetry.EventSource.
func (s *Snapshot) Events(_ context.Context, q telemetry.EventQuery) ([]telemetry.Event, error) {
	all, err := s.events()
	return filter(all, q.Match), err
}

// Objects implements telemetry.ObjectSource.
func (s *Snapshot) Objects(_ context.Context, q telemetry.ObjectQuery) ([]telemetry.Object, error) {
	all, err := s.objects()
	return filter(all, func(o telemetry.Object) bool { return q.Window.Contains(o.Seen) && q.Match(o.Entity) }), err
}

// Logs implements telemetry.LogSource.
func (s *Snapshot) Logs(_ context.Context, q telemetry.LogQuery) ([]telemetry.LogLine, bool, error) {
	all, err := s.logs()
	out, partial := limit(filter(all, q.Match), q.Limit)
	return out, partial, err
}

// Spans implements telemetry.TraceSource.
func (s *Snapshot) Spans(_ context.Context, q telemetry.SpanQuery) ([]telemetry.Span, bool, error) {
	all, err := s.spans()
	out, partial := limit(filter(all, func(sp telemetry.Span) bool {
		return q.Window.Contains(sp.Time) && (q.Service == "" || strings.EqualFold(sp.Service, q.Service)) &&
			(q.TraceID == "" || sp.TraceID == q.TraceID)
	}), q.Limit)
	return out, partial, err
}

// Metrics implements telemetry.MetricSource. Only files whose name contains the
// target are read, because a snapshot can hold hundreds of megabytes of them.
func (s *Snapshot) Metrics(ctx context.Context, q telemetry.MetricQuery) ([]telemetry.Series, error) {
	if q.Target == "" {
		return nil, errors.New("target is required")
	}
	files, err := filepath.Glob(filepath.Join(s.dir, metricsDir, "*_raw.tsv"))
	if err != nil {
		return nil, err
	}
	byKey := map[string]*telemetry.Series{}
	for _, f := range files {
		if !strings.Contains(strings.ToLower(filepath.Base(f)), strings.ToLower(q.Target)) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := readMetrics(f, q, byKey); err != nil {
			return nil, err
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]telemetry.Series, 0, len(keys))
	for _, k := range keys {
		sr := byKey[k]
		sort.SliceStable(sr.Points, func(i, j int) bool { return sr.Points[i].Time.Before(sr.Points[j].Time) })
		sr.Points = dedupe(sr.Points)
		out = append(out, *sr)
	}
	return out, nil
}

func readMetrics(path string, q telemetry.MetricQuery, out map[string]*telemetry.Series) error {
	return readTSV(path, func(r row) {
		name := r.get("metric_name")
		if q.Metric != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(q.Metric)) {
			return
		}
		t := parseTime(r.get("timestamp"))
		v, err := strconv.ParseFloat(r.get("value"), 64)
		if err != nil || t.IsZero() || !q.Window.Contains(t) {
			return
		}
		tags := parseTags(r.get("tags"))
		labels := map[string]string{}
		for _, k := range []string{"pod_name", "service_name", "namespace", "status_code", "metric_type"} {
			if x := r.get(k); x != "" {
				labels[k] = strings.Clone(x)
			}
		}
		if le := r.get("bucket_le"); le != "" {
			labels["le"] = strings.Clone(le)
		}
		for _, k := range []string{"container", "span_name", "span_kind", "status_code", "http_status_code", "scope", "failure_type", "resource", "device"} {
			if x := tags[k]; x != "" {
				labels[k] = x
			}
		}
		key := SeriesKey(name, labels)
		// Distinct source series that differ only in dropped labels must not be
		// interleaved, so the raw tags stay part of the identity.
		id := key + "\x00" + r.get("tags")
		sr := out[id]
		if sr == nil {
			sr = &telemetry.Series{Metric: strings.Clone(name), Labels: labels}
			out[id] = sr
		}
		sr.Points = append(sr.Points, telemetry.Point{Time: t, Value: v})
	})
}

// SeriesKey renders a metric and its labels in a stable order.
func SeriesKey(metric string, labels map[string]string) string {
	ks := make([]string, 0, len(labels))
	for k := range labels {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var b strings.Builder
	b.WriteString(metric)
	b.WriteByte('{')
	for i, k := range ks {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k + "=" + strconv.Quote(labels[k]))
	}
	b.WriteByte('}')
	return b.String()
}

func dedupe(p []telemetry.Point) []telemetry.Point {
	out := p[:0]
	for i, x := range p {
		if i > 0 && x.Time.Equal(out[len(out)-1].Time) {
			continue
		}
		out = append(out, x)
	}
	return out
}

type rawAlert struct {
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	State       string            `json:"state"`
	ActiveAt    time.Time         `json:"activeAt"`
}

func (s *Snapshot) loadAlerts() ([]telemetry.Alert, error) {
	files, err := filepath.Glob(filepath.Join(s.dir, alertsDir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	seen := map[string]*telemetry.Alert{}
	var order []string
	for _, f := range files {
		data, err := os.ReadFile(f) // #nosec G304 -- operator-chosen snapshot directory
		if err != nil {
			return nil, err
		}
		list, err := decodeAlerts(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		at := alertFileTime(f)
		for _, a := range list {
			lb, err := json.Marshal(a.Labels)
			if err != nil {
				return nil, err
			}
			k := string(lb) + a.ActiveAt.String()
			if seen[k] == nil {
				seen[k] = &telemetry.Alert{Name: a.Labels["alertname"], Labels: a.Labels, Annotations: a.Annotations, State: a.State, ActiveAt: a.ActiveAt, LastSeen: a.ActiveAt}
				order = append(order, k)
			}
			if at.After(seen[k].LastSeen) {
				seen[k].LastSeen, seen[k].Annotations, seen[k].State = at, a.Annotations, a.State
			}
		}
	}
	out := make([]telemetry.Alert, 0, len(order))
	for _, k := range order {
		out = append(out, *seen[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ActiveAt.Before(out[j].ActiveAt) })
	return out, nil
}

// decodeAlerts accepts a bare list or the Prometheus API envelope.
func decodeAlerts(data []byte) ([]rawAlert, error) {
	var list []rawAlert
	if json.Unmarshal(data, &list) == nil {
		return list, nil
	}
	var env struct {
		Data struct {
			Alerts []rawAlert `json:"alerts"`
		} `json:"data"`
		Alerts []rawAlert `json:"alerts"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	return append(env.Data.Alerts, env.Alerts...), nil
}

// alertFileTime reads the time from alerts_at_2025-12-15T17-30-09.384366.json.
func alertFileTime(path string) time.Time {
	n := strings.TrimSuffix(filepath.Base(path), ".json")
	if i := strings.LastIndex(n, "_"); i >= 0 {
		n = n[i+1:]
	}
	for _, layout := range []string{"2006-01-02T15-04-05", "2006-01-02T150405Z", "2006-01-02T150405"} {
		if t, err := time.Parse(layout, n); err == nil {
			return t
		}
	}
	return time.Time{}
}

func (s *Snapshot) loadEvents() ([]telemetry.Event, error) {
	var out []telemetry.Event
	seen := map[string]bool{}
	var bad error
	err := s.read(eventsFile, func(r row) {
		if body := r.get("body"); body != "" { // older layout: the raw watch event
			e, key, err := parseEvent([]byte(body))
			if err != nil {
				bad = err
			} else if !seen[key] {
				seen[key] = true
				out = append(out, e)
			}
			return
		}
		if r.get("object_kind") == "" { // duplicates of the next row, without details
			return
		}
		n, err := strconv.Atoi(r.get("event_count"))
		if err != nil || n < 1 {
			n = 1
		}
		t := parseTime(r.get("event_time"))
		if t.IsZero() {
			t = parseTime(r.get("timestamp"))
		}
		out = append(out, telemetry.Event{
			Time: t, Type: strings.Clone(r.get("event_kind")), Reason: strings.Clone(r.get("reason")),
			Message: strings.Clone(r.get("message")), Count: n,
			Object: telemetry.Entity{Namespace: strings.Clone(r.get("object_namespace")), Kind: strings.Clone(r.get("object_kind")), Name: strings.Clone(r.get("object_name"))},
		})
	})
	if err == nil && len(out) == 0 {
		err = bad // some bad rows are tolerable; nothing but bad rows is not
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, err
}

// parseEvent reads a watch event in the core/v1 or the events.k8s.io/v1 form.
// The two describe the same event, so the key leaves the form out.
func parseEvent(body []byte) (telemetry.Event, string, error) {
	type ref struct{ Kind, Namespace, Name string }
	var w struct {
		Object struct {
			Type, Reason, Message, Note string
			Count, DeprecatedCount      int
			InvolvedObject, Regarding   ref
			LastTimestamp, EventTime    *time.Time
			DeprecatedLastTimestamp     *time.Time
			Metadata                    struct {
				Name, ResourceVersion string
				CreationTimestamp     time.Time
			}
		}
	}
	if err := json.Unmarshal(body, &w); err != nil {
		return telemetry.Event{}, "", fmt.Errorf("event: %w", err)
	}
	o := w.Object
	at := o.Metadata.CreationTimestamp
	for _, t := range []*time.Time{o.EventTime, o.DeprecatedLastTimestamp, o.LastTimestamp} {
		if t != nil && !t.IsZero() {
			at = *t
		}
	}
	r := o.InvolvedObject
	if r.Kind == "" {
		r = o.Regarding
	}
	return telemetry.Event{
		Time: at.UTC(), Type: o.Type, Reason: o.Reason, Message: o.Message + o.Note, Count: max(1, o.Count, o.DeprecatedCount),
		Object: telemetry.Entity{Namespace: r.Namespace, Kind: r.Kind, Name: r.Name},
	}, o.Metadata.Name + "/" + o.Metadata.ResourceVersion, nil
}

func (s *Snapshot) loadObjects() ([]telemetry.Object, error) {
	var out []telemetry.Object
	var bad error
	err := s.read(objectsFile, func(r row) {
		o := telemetry.Object{
			Entity: telemetry.Entity{Namespace: strings.Clone(r.get("namespace")), Kind: strings.Clone(r.get("object_kind")), Name: strings.Clone(r.get("object_name"))},
			Seen:   parseTime(r.get("timestamp")), Body: json.RawMessage(r.get("body")),
		}
		if o.Entity.Kind == "" { // older layout: only the body says what it is
			var h struct {
				Kind     string
				Object   json.RawMessage
				Metadata struct{ Namespace, Name string }
			}
			if err := json.Unmarshal(o.Body, &h); err != nil {
				bad = fmt.Errorf("object: %w", err)
				return
			}
			if h.Kind == "" && len(h.Object) > 0 { // wrapped in a watch event
				o.Body = h.Object
				if err := json.Unmarshal(o.Body, &h); err != nil {
					bad = fmt.Errorf("object: %w", err)
					return
				}
			}
			o.Entity = telemetry.Entity{Namespace: h.Metadata.Namespace, Kind: h.Kind, Name: h.Metadata.Name}
		}
		out = append(out, o)
	})
	if err == nil && len(out) == 0 {
		err = bad
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seen.Before(out[j].Seen) })
	return out, err
}

func (s *Snapshot) loadLogs() ([]telemetry.LogLine, error) {
	in := interner{}
	var out []telemetry.LogLine
	err := s.read(logsFile, func(r row) {
		ns, pod, body := r.get("k8s_namespace"), r.get("k8s_pod_name"), r.get("body")
		if res := r.get("resource_attributes"); res != "" {
			ns, pod = tag(res, "k8s.namespace.name"), tag(res, "k8s.pod.name")
			if ex := tag(r.get("log_attributes"), "exception.message"); ex != "" && !strings.Contains(body, ex) {
				body += " | exception: " + ex
			}
		}
		out = append(out, telemetry.LogLine{
			Time: parseTime(r.get("timestamp")), Severity: in.of(r.get("severity_text")), Service: in.of(r.get("service_name")),
			Namespace: in.of(ns), Pod: in.of(pod), Body: strings.Clone(body),
		})
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, err
}

// peerKeys are the span attributes that say what a call was made to.
var peerKeys = []string{"server.address", "net.peer.name", "peer.service", "upstream_cluster", "db.system", "http.status_code", "http.response.status_code", "rpc.grpc.status_code"}

func (s *Snapshot) loadSpans() ([]telemetry.Span, error) {
	in := interner{}
	var out []telemetry.Span
	err := s.read(tracesFile, func(r row) {
		var d time.Duration
		if ns, err := strconv.ParseInt(r.get("duration"), 10, 64); err == nil {
			d = time.Duration(ns)
		} else if ms, err := strconv.ParseFloat(r.get("duration_ms"), 64); err == nil {
			d = time.Duration(ms * float64(time.Millisecond))
		}
		sp := telemetry.Span{
			Time: parseTime(r.get("timestamp")), TraceID: in.of(r.get("trace_id")), SpanID: strings.Clone(r.get("span_id")), ParentID: strings.Clone(r.get("parent_span_id")),
			Service: in.of(r.get("service_name")), Name: in.of(r.get("span_name")), Kind: in.of(r.get("span_kind")),
			Duration: d, Error: strings.EqualFold(strings.TrimPrefix(r.get("status_code"), "STATUS_CODE_"), "error"), StatusMessage: in.of(r.get("status_message")),
		}
		if attrs := r.get("span_attributes"); attrs != "" {
			var peer []string
			for _, k := range peerKeys {
				if v := tag(attrs, k); v != "" {
					peer = append(peer, k+"="+v)
				}
			}
			sp.Peer = in.of(strings.Join(peer, " "))
			if ex := tag(r.get("events.attributes"), "exception.message"); sp.Error && ex != "" && !strings.Contains(sp.StatusMessage, ex) {
				sp.StatusMessage = in.of(strings.TrimSpace(sp.StatusMessage + " exception: " + ex))
			}
		}
		out = append(out, sp)
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, err
}

// tag finds one value in Python-dict text without parsing all of it, because
// these files have millions of rows.
func tag(s, key string) string {
	_, rest, ok := strings.Cut(s, "'"+key+"': ")
	if !ok || rest == "" || (rest[0] != '\'' && rest[0] != '"') {
		return ""
	}
	v, _, ok := strings.Cut(rest[1:], rest[:1])
	if !ok {
		return ""
	}
	return v
}

// read parses a file of the snapshot. A missing file is an absent signal.
func (s *Snapshot) read(name string, fn func(row)) error {
	err := readTSV(filepath.Join(s.dir, name), fn)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

type row struct {
	cols map[string]int
	rec  []string
}

func (r row) get(name string) string {
	if i, ok := r.cols[column(name)]; ok && i < len(r.rec) {
		return r.rec[i]
	}
	return ""
}

// column makes the names of both published layouts equal: older snapshots write
// ParentSpanId where newer ones write parent_span_id.
func column(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "")) }

func readTSV(path string, fn func(row)) (err error) {
	f, err := os.Open(path) // #nosec G304 -- operator-chosen snapshot directory
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	cr := csv.NewReader(bufio.NewReaderSize(f, 1<<20))
	cr.Comma, cr.LazyQuotes, cr.FieldsPerRecord, cr.ReuseRecord = '\t', true, -1, true
	head, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	cols := make(map[string]int, len(head))
	for i, h := range head {
		cols[column(h)] = i
	}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fn(row{cols, rec})
	}
}

func parseTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// parseTags reads the Python-dict text ITBench writes: {'k': 'v', ...}.
func parseTags(s string) map[string]string {
	out := map[string]string{}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "{'"), "'}")
	for _, kv := range strings.Split(s, "', '") {
		if k, v, ok := strings.Cut(kv, "': '"); ok {
			out[strings.Clone(k)] = strings.Clone(v)
		}
	}
	return out
}

// interner keeps one copy of values that repeat across millions of rows.
type interner map[string]string

func (in interner) of(s string) string {
	if v, ok := in[s]; ok {
		return v
	}
	s = strings.Clone(s)
	in[s] = s
	return s
}

func filter[T any](in []T, keep func(T) bool) []T {
	var out []T
	for _, x := range in {
		if keep(x) {
			out = append(out, x)
		}
	}
	return out
}

// limit also reports whether it left something out.
func limit[T any](in []T, n int) ([]T, bool) {
	if n > 0 && len(in) > n {
		return in[:n], true
	}
	return in, false
}
