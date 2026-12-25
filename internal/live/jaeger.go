package live

import (
	"context"
	"fmt"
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
	var services struct{ Data []string }
	if q.Service != "" {
		services.Data = []string{q.Service}
	} else if err := j.get(ctx, "/api/services", nil, &services); err != nil {
		return nil, false, fmt.Errorf("jaeger: %w", err)
	}
	seen := map[string]bool{}
	var out []telemetry.Span
	partial := false
	part := q.Window.End.Sub(q.Window.Start) / jaegerSlices
	for _, svc := range services.Data {
		for i := range jaegerSlices {
			from := q.Window.Start.Add(time.Duration(i) * part)
			var r struct{ Data []jaegerTrace }
			if err := j.get(ctx, "/api/traces", url.Values{
				"service": {svc}, "limit": {strconv.Itoa(jaegerLimit)},
				"start": {strconv.FormatInt(from.UnixMicro(), 10)}, "end": {strconv.FormatInt(from.Add(part).UnixMicro(), 10)},
			}, &r); err != nil {
				return nil, false, fmt.Errorf("jaeger: %w", err)
			}
			partial = partial || len(r.Data) >= jaegerLimit
			for _, t := range r.Data {
				for _, sp := range t.convert() {
					if !seen[sp.TraceID+sp.SpanID] && q.Window.Contains(sp.Time) && (q.TraceID == "" || q.TraceID == sp.TraceID) {
						seen[sp.TraceID+sp.SpanID] = true
						out = append(out, sp)
					}
				}
			}
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Time.Before(out[b].Time) })
	if q.Limit > 0 && len(out) > q.Limit {
		out, partial = out[:q.Limit], true
	}
	return out, partial, nil
}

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
			case "server.address", "net.peer.name", "peer.service", "db.system", "http.status_code", "http.response.status_code":
				peer = append(peer, g.Key+"="+v)
			}
		}
		sort.Strings(peer)
		sp.Peer = strings.Join(peer, " ")
		out = append(out, sp)
	}
	return out
}
