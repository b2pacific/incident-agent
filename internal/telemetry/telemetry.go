// Package telemetry defines the signals an investigation can read. Each signal
// has its own small interface, so a deployment wires up only what it has.
package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Window is a time range. A zero bound is open.
type Window struct {
	Start, End time.Time
}

// Contains reports whether t is inside the window, bounds included.
func (w Window) Contains(t time.Time) bool {
	return (w.Start.IsZero() || !t.Before(w.Start)) && (w.End.IsZero() || !t.After(w.End))
}

// Entity names one thing that can be at fault, such as otel-demo/Deployment/cart.
type Entity struct {
	Namespace, Kind, Name string
}

// ClusterScope is the namespace written for objects that have none.
const ClusterScope = "cluster"

// ParseEntity reads the namespace/Kind/name form.
func ParseEntity(s string) (Entity, error) {
	p := strings.SplitN(strings.TrimSpace(s), "/", 3)
	if len(p) != 3 || p[0] == "" || p[1] == "" || p[2] == "" {
		return Entity{}, fmt.Errorf("entity %q is not in the form namespace/Kind/name", s)
	}
	return Entity{Namespace: p[0], Kind: p[1], Name: p[2]}, nil
}

func (e Entity) String() string {
	ns := e.Namespace
	if ns == "" {
		ns = ClusterScope
	}
	return ns + "/" + e.Kind + "/" + e.Name
}

// Alert is one alert as seen over the snapshot or by the alert manager.
type Alert struct {
	Name        string
	Labels      map[string]string
	Annotations map[string]string
	State       string
	ActiveAt    time.Time
	LastSeen    time.Time
}

// Event is a Kubernetes event.
type Event struct {
	Time            time.Time // when it was last seen
	First           time.Time // when it was first seen, if the source says so
	Type            string    // Normal or Warning
	Reason, Message string
	Object          Entity
	Count           int
}

// Object is one observed version of a Kubernetes object.
type Object struct {
	Entity Entity
	Seen   time.Time
	Body   json.RawMessage
}

// LogLine is one log record.
type LogLine struct {
	Time                              time.Time
	Severity, Service, Namespace, Pod string
	Body                              string
}

// Span is one trace span.
type Span struct {
	Time                      time.Time
	TraceID, SpanID, ParentID string
	Service, Name, Kind       string
	Duration                  time.Duration
	Error                     bool
	StatusMessage             string
	Peer                      string // what a call was made to, when recorded
}

// Point is one metric sample.
type Point struct {
	Time  time.Time
	Value float64
}

// Series is one metric time series.
type Series struct {
	Metric string
	Labels map[string]string
	Points []Point
}

// EventQuery filters events. Empty fields match everything.
type EventQuery struct {
	Window                        Window
	Namespace, Kind, Name, Reason string // Name and Reason are substrings
	WarningsOnly                  bool
}

// Match reports whether e satisfies the query. An event that repeats matches if
// any part of its time does.
func (q EventQuery) Match(e Event) bool {
	during := q.Window.Contains(e.Time)
	if !e.First.IsZero() {
		during = (q.Window.Start.IsZero() || !e.Time.Before(q.Window.Start)) && (q.Window.End.IsZero() || !e.First.After(q.Window.End))
	}
	return during &&
		(q.Namespace == "" || e.Object.Namespace == q.Namespace) &&
		(q.Kind == "" || strings.EqualFold(e.Object.Kind, q.Kind)) &&
		containsFold(e.Object.Name, q.Name) && containsFold(e.Reason, q.Reason) &&
		(!q.WarningsOnly || e.Type == "Warning")
}

// ObjectQuery filters objects. Name is a substring unless Exact is set.
type ObjectQuery struct {
	Window                Window
	Namespace, Kind, Name string
	Exact                 bool
}

// Match reports whether an entity satisfies the query, ignoring time.
func (q ObjectQuery) Match(e Entity) bool {
	if q.Namespace != "" && e.Namespace != q.Namespace && (q.Namespace != ClusterScope || e.Namespace != "") {
		return false
	}
	if q.Kind != "" && !strings.EqualFold(e.Kind, q.Kind) {
		return false
	}
	if q.Exact {
		return e.Name == q.Name
	}
	return containsFold(e.Name, q.Name)
}

// LogQuery filters logs. Contains is a case-insensitive substring of the body.
type LogQuery struct {
	Window                 Window
	Service, Pod, Contains string
	MinSeverity            string // "", "warn" or "error"
	Limit                  int
}

// Match reports whether l satisfies the query, ignoring Limit.
func (q LogQuery) Match(l LogLine) bool {
	return q.Window.Contains(l.Time) &&
		(q.Service == "" || strings.EqualFold(l.Service, q.Service)) &&
		containsFold(l.Pod, q.Pod) && SeverityRank(l.Severity) >= SeverityRank(q.MinSeverity) &&
		containsFold(l.Body, q.Contains)
}

// SeverityRank orders severities: 0 unknown or below warning, 1 warning, 2 error.
func SeverityRank(s string) int {
	switch strings.ToLower(s) {
	case "warn", "warning":
		return 1
	case "error", "err", "fatal", "critical", "crit", "panic", "alert", "emergency":
		return 2
	}
	return 0
}

// SpanQuery filters spans.
type SpanQuery struct {
	Window  Window
	Service string
	TraceID string
	Limit   int
}

// MetricQuery selects series. Target is part of a pod or service name, and
// Metric part of the metric name.
type MetricQuery struct {
	Window         Window
	Target, Metric string
}

// The interfaces below are implemented by snapshot and live backends.
type (
	// AlertSource lists alerts.
	AlertSource interface {
		Alerts(ctx context.Context, w Window) ([]Alert, error)
	}
	// EventSource lists Kubernetes events, oldest first.
	EventSource interface {
		Events(ctx context.Context, q EventQuery) ([]Event, error)
	}
	// ObjectSource lists object versions, oldest first.
	ObjectSource interface {
		Objects(ctx context.Context, q ObjectQuery) ([]Object, error)
	}
	// GapSource is an ObjectSource that may be unable to read some kinds. Gaps
	// names them as of the last call.
	GapSource interface {
		Gaps() []string
	}
	// LogSource lists log lines, oldest first. partial means that the backend
	// held more than it returned, so counts are only a sample.
	LogSource interface {
		Logs(ctx context.Context, q LogQuery) (lines []LogLine, partial bool, err error)
	}
	// TraceSource lists spans. partial is as for LogSource.
	TraceSource interface {
		Spans(ctx context.Context, q SpanQuery) (spans []Span, partial bool, err error)
	}
	// MetricSource reads metrics.
	MetricSource interface {
		Metrics(ctx context.Context, q MetricQuery) ([]Series, error)
	}
	// PromQLSource is a MetricSource that also accepts PromQL.
	PromQLSource interface {
		PromQL(ctx context.Context, w Window, expr string) ([]Series, error)
	}
	// CommitSource reads recent code or config changes.
	CommitSource interface {
		Commits(ctx context.Context, w Window) ([]Commit, error)
		Patch(ctx context.Context, repo, hash string) (string, error)
	}
	// ProfileSource captures CPU, heap or goroutine profiles.
	ProfileSource interface {
		Targets() []string
		Top(ctx context.Context, target, kind string, limit int) (string, error)
	}
)

// Commit is one change in a watched repository.
type Commit struct {
	Repo, Hash, Author, Subject string
	Time                        time.Time
	Files                       []string
}

// Sources is everything one investigation may read. A nil field means the
// signal is not available, and its tools are not offered to the model.
type Sources struct {
	Name   string
	Window Window // the whole period with data
	// Began is when the first alert started, if whoever asks knows it. It is
	// used when the alerts themselves do not tell.
	Began    time.Time
	Alerts   AlertSource
	Events   EventSource
	Objects  ObjectSource
	Logs     LogSource
	Traces   TraceSource
	Metrics  MetricSource
	Commits  CommitSource
	Profiles ProfileSource
	Past     []PastIncident // earlier investigations, newest first
}

// What a person said about an answer. Empty means that nobody checked it.
const (
	Right = "right"
	Wrong = "wrong"
)

// PastIncident is an earlier investigation.
type PastIncident struct {
	ID, Title       string
	Began           time.Time
	Answer, Summary string
	Verdict, Note   string // from a person
	SameAlert       bool   // as the incident under investigation
}

func containsFold(s, sub string) bool {
	return sub == "" || strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}
