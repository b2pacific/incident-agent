package live

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/b2pacific/incident-agent/internal/snapshot"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Prometheus reads metrics and alert history. It also works with servers that
// offer the same API, such as Thanos and Mimir.
type Prometheus struct{ Endpoint }

// targetLabels are the labels that commonly name a workload.
var targetLabels = []string{"pod", "service_name", "service", "container", "job", "app"}

// maxSeries bounds one answer.
const maxSeries = 400

// Metrics implements telemetry.MetricSource.
func (p Prometheus) Metrics(ctx context.Context, q telemetry.MetricQuery) ([]telemetry.Series, error) {
	seen := map[string]bool{}
	var out []telemetry.Series
	for _, l := range targetLabels {
		expr := fmt.Sprintf(`{__name__=~%s,__name__!~".*_bucket|ALERTS.*",%s=~%s}`, contains(q.Metric), l, contains(q.Target))
		series, err := p.PromQL(ctx, q.Window, expr)
		if err != nil {
			return nil, err
		}
		for _, s := range series {
			if k := snapshot.SeriesKey(s.Metric, s.Labels); !seen[k] && len(out) < maxSeries {
				seen[k] = true
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// contains is a quoted regular expression for "has this text, in any case".
func contains(s string) string {
	if s == "" {
		return `".+"`
	}
	return strconv.Quote("(?i).*" + regexp.QuoteMeta(s) + ".*")
}

// PromQL implements telemetry.PromQLSource.
func (p Prometheus) PromQL(ctx context.Context, w telemetry.Window, expr string) ([]telemetry.Series, error) {
	step := math.Max(15, w.End.Sub(w.Start).Seconds()/200)
	var r struct {
		Data struct {
			Result []struct {
				Metric map[string]string    `json:"metric"`
				Values [][2]json.RawMessage `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := p.get(ctx, "/api/v1/query_range", url.Values{
		"query": {expr}, "start": {unix(w.Start)}, "end": {unix(w.End)}, "step": {strconv.FormatFloat(step, 'f', 0, 64)}, "timeout": {"30s"},
	}, &r); err != nil {
		return nil, fmt.Errorf("prometheus: %w", err)
	}
	out := make([]telemetry.Series, 0, len(r.Data.Result))
	for _, x := range r.Data.Result {
		s := telemetry.Series{Metric: x.Metric["__name__"], Labels: x.Metric}
		delete(x.Metric, "__name__")
		for _, v := range x.Values {
			var ts float64
			var val string
			if err := json.Unmarshal(v[0], &ts); err != nil {
				return nil, fmt.Errorf("prometheus: %w", err)
			}
			if err := json.Unmarshal(v[1], &val); err != nil {
				return nil, fmt.Errorf("prometheus: %w", err)
			}
			f, err := strconv.ParseFloat(val, 64)
			if err != nil || math.IsNaN(f) {
				continue
			}
			s.Points = append(s.Points, telemetry.Point{Time: time.UnixMilli(int64(ts * 1000)).UTC(), Value: f})
		}
		out = append(out, s)
	}
	return out, nil
}

func unix(t time.Time) string { return strconv.FormatFloat(float64(t.UnixMilli())/1000, 'f', 3, 64) }

// Alerts implements telemetry.AlertSource from the ALERTS series, which keeps
// alerts that have since resolved.
func (p Prometheus) Alerts(ctx context.Context, w telemetry.Window) ([]telemetry.Alert, error) {
	series, err := p.PromQL(ctx, w, `ALERTS{alertstate="firing"}`)
	if err != nil {
		return nil, err
	}
	notes, err := p.annotations(ctx)
	if err != nil {
		return nil, err
	}
	step := time.Duration(math.Max(15, w.End.Sub(w.Start).Seconds()/200) * float64(time.Second))
	var out []telemetry.Alert
	for _, s := range series {
		delete(s.Labels, "alertstate")
		var cur *telemetry.Alert
		for _, pt := range s.Points {
			if cur == nil || pt.Time.Sub(cur.LastSeen) > 2*step { // a gap is a new episode
				out = append(out, telemetry.Alert{Name: s.Labels["alertname"], Labels: s.Labels, Annotations: notes[s.Labels["alertname"]], State: "resolved", ActiveAt: pt.Time})
				cur = &out[len(out)-1]
			}
			cur.LastSeen = pt.Time
		}
		if cur != nil && w.End.Sub(cur.LastSeen) <= 2*step {
			cur.State = "firing"
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ActiveAt.Before(out[j].ActiveAt) })
	return out, nil
}

// annotations maps alert names to the text of their rules.
func (p Prometheus) annotations(ctx context.Context) (map[string]map[string]string, error) {
	var r struct {
		Data struct {
			Groups []struct {
				Rules []struct {
					Name        string
					Query       string
					Annotations map[string]string
				}
			}
		}
	}
	if err := p.get(ctx, "/api/v1/rules", url.Values{"type": {"alert"}}, &r); err != nil {
		return nil, fmt.Errorf("prometheus: %w", err)
	}
	out := map[string]map[string]string{}
	for _, g := range r.Data.Groups {
		for _, x := range g.Rules {
			d := x.Annotations["description"]
			if d == "" {
				d = x.Annotations["summary"]
			}
			out[x.Name] = map[string]string{"description": d + " (rule: " + x.Query + ")"}
		}
	}
	return out, nil
}
