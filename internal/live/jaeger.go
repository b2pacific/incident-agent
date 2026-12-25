package live

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Jaeger reads traces from the Jaeger query service.
type Jaeger struct{ Endpoint }

const (
	jaegerSlices = 6
	jaegerLimit  = 60 // traces for each service and part of the period
)

type jaegerTrace struct {
	Spans []struct {
		TraceID       string
		SpanID        string
		OperationName string
		StartTime     int64 // microseconds
		Duration      int64
		ProcessID     string
		References    []struct{ RefType, SpanID string }
		Tags          []jaegerTag
	}
	Processes map[string]struct{ ServiceName string }
}

type jaegerTag struct {
	Key   string
	Value any
}

// Spans implements telemetry.TraceSource. Jaeger can only be asked for one
// service at a time, so this samples traces of each service across the period.
func (j Jaeger) Spans(ctx context.Context, q telemetry.SpanQuery) ([]telemetry.Span, bool, error) {
	var r struct {
		Services []string // v3
		Data     []string // older versions
	}
	fetch := j.v3
	err := j.get(ctx, "/api/v3/services", nil, &r)
	if errors.Is(err, errNotFound) {
		fetch = j.legacy
		err = j.get(ctx, "/api/services", nil, &r)
	}
	if err != nil {
		return nil, false, fmt.Errorf("jaeger: %w", err)
	}
	services := append(r.Services, r.Data...)
	if q.Service != "" {
		services = []string{q.Service}
	}
	seen := map[string]bool{}
	var out []telemetry.Span
	partial := false
	part := q.Window.End.Sub(q.Window.Start) / jaegerSlices
	for _, svc := range services {
		if strings.HasPrefix(svc, "jaeger") { // it traces itself
			continue
		}
		for i := range jaegerSlices {
			from := q.Window.Start.Add(time.Duration(i) * part)
			spans, err := fetch(ctx, svc, telemetry.Window{Start: from, End: from.Add(part)})
			if err != nil {
				return nil, false, fmt.Errorf("jaeger: %w", err)
			}
			traces := map[string]bool{}
			for _, sp := range spans {
				traces[sp.TraceID] = true
				if !seen[sp.TraceID+sp.SpanID] && q.Window.Contains(sp.Time) && (q.TraceID == "" || q.TraceID == sp.TraceID) {
					seen[sp.TraceID+sp.SpanID] = true
					out = append(out, sp)
				}
			}
			partial = partial || len(traces) >= jaegerLimit
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Time.Before(out[b].Time) })
	if q.Limit > 0 && len(out) > q.Limit {
		out, partial = out[:q.Limit], true
	}
	return out, partial, nil
}

func (j Jaeger) legacy(ctx context.Context, service string, w telemetry.Window) ([]telemetry.Span, error) {
	var r struct{ Data []jaegerTrace }
	err := j.get(ctx, "/api/traces", url.Values{
		"service": {service}, "limit": {strconv.Itoa(jaegerLimit)},
		"start": {strconv.FormatInt(w.Start.UnixMicro(), 10)}, "end": {strconv.FormatInt(w.End.UnixMicro(), 10)},
	}, &r)
	var out []telemetry.Span
	for _, t := range r.Data {
		out = append(out, t.convert()...)
	}
	return out, err
}

type otlpAttr struct {
	Key   string
	Value map[string]any
}

type otlpTraces struct {
	Result struct {
		ResourceSpans []struct {
			Resource   struct{ Attributes []otlpAttr }
			ScopeSpans []struct {
				Spans []struct {
					TraceID, SpanID, ParentSpanID, Name string
					Kind                                int
					StartTimeUnixNano, EndTimeUnixNano  int64 `json:",string"`
					Attributes                          []otlpAttr
					Status                              struct {
						Code    int
						Message string
					}
				}
			}
		}
	}
}

var otlpKinds = []string{"", "internal", "server", "client", "producer", "consumer"}

// v3 reads the API of current versions, which answers in OTLP. Long answers
// come as several JSON documents, one after the other.
func (j Jaeger) v3(ctx context.Context, service string, w telemetry.Window) ([]telemetry.Span, error) {
	n := strconv.Itoa(jaegerLimit)
	data, err := j.fetch(ctx, "/api/v3/traces", url.Values{
		"query.service_name": {service}, "query.search_depth": {n}, "query.num_traces": {n}, // the name of the limit depends on the version
		"query.start_time_min": {w.Start.Format(time.RFC3339Nano)}, "query.start_time_max": {w.End.Format(time.RFC3339Nano)},
	})
	if errors.Is(err, errNotFound) { // also the answer when no trace matches
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []telemetry.Span
	for d := json.NewDecoder(bytes.NewReader(data)); ; {
		var t otlpTraces
		if err := d.Decode(&t); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		for _, rs := range t.Result.ResourceSpans {
			svc := ""
			for _, a := range rs.Resource.Attributes {
				if a.Key == "service.name" {
					svc = a.text()
				}
			}
			for _, ss := range rs.ScopeSpans {
				for _, s := range ss.Spans {
					sp := telemetry.Span{Time: time.Unix(0, s.StartTimeUnixNano).UTC(), TraceID: s.TraceID, SpanID: s.SpanID, ParentID: s.ParentSpanID, Service: svc,
						Name: s.Name, Duration: time.Duration(s.EndTimeUnixNano - s.StartTimeUnixNano), Error: s.Status.Code == 2, StatusMessage: s.Status.Message}
					if s.Kind > 0 && s.Kind < len(otlpKinds) {
						sp.Kind = otlpKinds[s.Kind]
					}
					var peer []string
					for _, a := range s.Attributes {
						if peerTags[a.Key] {
							peer = append(peer, a.Key+"="+a.text())
						}
					}
					sort.Strings(peer)
					sp.Peer = strings.Join(peer, " ")
					out = append(out, sp)
				}
			}
		}
	}
}

func (a otlpAttr) text() string {
	for _, v := range a.Value { // one of stringValue, intValue and so on
		return fmt.Sprint(v)
	}
	return ""
}

// peerTags say what a span talked to and how it went.
var peerTags = map[string]bool{"server.address": true, "net.peer.name": true, "peer.service": true, "db.system": true, "http.status_code": true, "http.response.status_code": true}

func (t jaegerTrace) convert() []telemetry.Span {
	out := make([]telemetry.Span, 0, len(t.Spans))
	for _, s := range t.Spans {
		sp := telemetry.Span{
			Time: time.UnixMicro(s.StartTime).UTC(), TraceID: s.TraceID, SpanID: s.SpanID, Service: t.Processes[s.ProcessID].ServiceName,
			Name: s.OperationName, Duration: time.Duration(s.Duration) * time.Microsecond,
		}
		for _, r := range s.References {
			if r.RefType == "CHILD_OF" {
				sp.ParentID = r.SpanID
			}
		}
		var peer []string
		for _, g := range s.Tags {
			v := fmt.Sprint(g.Value)
			switch g.Key {
			case "span.kind":
				sp.Kind = v
			case "error":
				sp.Error = sp.Error || v == "true"
			case "otel.status_code":
				sp.Error = sp.Error || v == "ERROR"
			case "otel.status_description":
				sp.StatusMessage = v
			}
			if peerTags[g.Key] {
				peer = append(peer, g.Key+"="+v)
			}
		}
		sort.Strings(peer)
		sp.Peer = strings.Join(peer, " ")
		out = append(out, sp)
	}
	return out
}
