package live

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Loki reads logs. The label names depend on how logs are shipped.
type Loki struct {
	Endpoint       `yaml:",inline"`
	ServiceLabel   string `yaml:"service_label"`
	PodLabel       string `yaml:"pod_label"`
	NamespaceLabel string `yaml:"namespace_label"`
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

const (
	lokiSlices = 8    // the period is read in parts, so a cap does not hide its end
	lokiLimit  = 1000 // lines for each part
)

// Logs implements telemetry.LogSource.
func (l Loki) Logs(ctx context.Context, q telemetry.LogQuery) ([]telemetry.LogLine, bool, error) {
	if q.Window.Start.IsZero() || q.Window.End.IsZero() {
		return nil, false, errors.New("loki: a time range is required")
	}
	expr := l.query(q)
	slices, limit := lokiSlices, lokiLimit
	if q.Limit > 0 {
		slices, limit = 1, q.Limit
	}
	part := q.Window.End.Sub(q.Window.Start) / time.Duration(slices)
	var out []telemetry.LogLine
	partial := false
	for i := range slices {
		from := q.Window.Start.Add(time.Duration(i) * part)
		to := from.Add(part)
		if i == slices-1 {
			to = q.Window.End.Add(time.Nanosecond) // the end is exclusive
		}
		var r struct {
			Data struct {
				Result []struct {
					Stream map[string]string
					Values [][]any
				}
			}
		}
		if err := l.get(ctx, "/loki/api/v1/query_range", url.Values{
			"query": {expr}, "start": {strconv.FormatInt(from.UnixNano(), 10)}, "end": {strconv.FormatInt(to.UnixNano(), 10)},
			"limit": {strconv.Itoa(limit)}, "direction": {"forward"},
		}, &r); err != nil {
			return nil, false, fmt.Errorf("loki: %w", err)
		}
		n := 0
		for _, s := range r.Data.Result {
			for _, v := range s.Values {
				if len(v) < 2 {
					continue
				}
				ts, _ := v[0].(string)
				body, _ := v[1].(string)
				ns, err := strconv.ParseInt(ts, 10, 64)
				if err != nil {
					return nil, false, fmt.Errorf("loki: time %q: %w", ts, err)
				}
				n++
				out = append(out, telemetry.LogLine{
					Time: time.Unix(0, ns).UTC(), Severity: or(s.Stream["detected_level"], or(s.Stream["level"], s.Stream["severity"])),
					Service: s.Stream[or(l.ServiceLabel, "service_name")], Pod: s.Stream[or(l.PodLabel, "pod")],
					Namespace: s.Stream[or(l.NamespaceLabel, "namespace")], Body: body,
				})
			}
		}
		partial = partial || n >= limit
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, partial, nil
}

func (l Loki) query(q telemetry.LogQuery) string {
	var sel []string
	if q.Service != "" {
		sel = append(sel, or(l.ServiceLabel, "service_name")+"="+strconv.Quote(q.Service))
	}
	if q.Pod != "" {
		sel = append(sel, or(l.PodLabel, "pod")+"=~"+contains(q.Pod))
	}
	if len(sel) == 0 {
		sel = append(sel, or(l.ServiceLabel, "service_name")+`=~".+"`)
	}
	expr := "{" + strings.Join(sel, ",") + "}"
	if q.Contains != "" {
		expr += " |~ " + strconv.Quote("(?i)"+regexp.QuoteMeta(q.Contains))
	}
	switch telemetry.SeverityRank(q.MinSeverity) {
	case 2:
		expr += ` | detected_level=~"(?i)err.*|fatal|crit.*|panic|alert|emerg.*"`
	case 1:
		expr += ` | detected_level=~"(?i)warn.*|err.*|fatal|crit.*|panic|alert|emerg.*"`
	}
	return expr
}
