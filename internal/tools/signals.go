package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/snapshot"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func (b *Toolbox) listAlerts(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[span](raw)
	if err != nil {
		return "", err
	}
	w, err := b.window(in)
	if err != nil {
		return "", err
	}
	alerts, err := b.src.Alerts.Alerts(ctx, w)
	err = b.saw("alerts", err)
	if err != nil {
		return "", err
	}
	type group struct {
		a     telemetry.Alert
		n     int
		first time.Time
		last  time.Time
	}
	groups := map[string]*group{}
	for _, a := range alerts {
		var subject []string
		for _, k := range []string{"namespace", "service_name", "service", "deployment", "statefulset", "daemonset", "pod", "container", "node", "job_name", "persistentvolumeclaim"} {
			if k == "service" && strings.HasPrefix(a.Labels[k], "prometheus-") { // the scraper, not the subject
				continue
			}
			if v := a.Labels[k]; v != "" {
				subject = append(subject, k+"="+v)
			}
		}
		key := a.Name + " " + strings.Join(subject, " ")
		g := groups[key]
		if g == nil {
			g = &group{a: a, first: a.ActiveAt}
			groups[key] = g
		}
		g.n++
		if a.ActiveAt.Before(g.first) {
			g.first = a.ActiveAt
		}
		if !a.LastSeen.Before(g.last) {
			g.last, g.a = a.LastSeen, a
		}
	}
	keys := sortedKeys(groups)
	sort.SliceStable(keys, func(i, j int) bool { return groups[keys[i]].first.Before(groups[keys[j]].first) })
	var main, quiet strings.Builder
	for _, k := range keys {
		g := groups[k]
		if noise[g.a.Name] {
			fmt.Fprintf(&quiet, " %s", g.a.Name)
			continue
		}
		began := clock(g.first)
		if g.first.Sub(w.Start).Abs() < time.Second { // as far back as the source looked
			began = "at or before " + began
		}
		d := g.a.Annotations["description"]
		if d == "" {
			d = g.a.Annotations["summary"]
		}
		fmt.Fprintf(&main, "%s [%s] began %s, last seen %s, episodes %d: %s\n", strings.TrimSpace(k), strings.TrimPrefix(g.a.Labels["severity"]+", "+g.a.State, ", "), began, clock(g.last), g.n, oneLine(d, 240))
	}
	out := fmt.Sprintf("Data covers %s to %s. %s\n", clock(b.src.Window.Start), clock(b.src.Window.End), b.Timing()) + main.String()
	if main.Len() == 0 {
		out += "No workload alerts.\n"
	}
	if quiet.Len() > 0 {
		out += "Background alerts that say nothing about a workload:" + quiet.String() + "\n"
	}
	return out, nil
}

func (b *Toolbox) searchEvents(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct {
		span
		Namespace    string `json:"namespace"`
		Kind         string `json:"kind"`
		Name         string `json:"name"`
		Reason       string `json:"reason"`
		WarningsOnly bool   `json:"warnings_only"`
	}](raw)
	if err != nil {
		return "", err
	}
	w, err := b.window(in.span)
	if err != nil {
		return "", err
	}
	events, err := b.src.Events.Events(ctx, telemetry.EventQuery{Window: w, Namespace: in.Namespace, Kind: in.Kind, Name: in.Name, Reason: in.Reason, WarningsOnly: in.WarningsOnly})
	err = b.saw("events", err)
	if err != nil {
		return "", err
	}
	type group struct {
		e           telemetry.Event
		n           int
		first, last time.Time
	}
	groups := map[string]*group{}
	var order []*group
	for _, e := range events {
		k := e.Type + e.Reason + e.Object.String() + Template(e.Message)
		g := groups[k]
		if g == nil {
			g = &group{e: e, first: e.Time}
			groups[k] = g
			order = append(order, g)
		}
		if !e.First.IsZero() && e.First.Before(g.first) {
			g.first = e.First
		}
		g.last = e.Time
		if e.Count > g.n { // Kubernetes reports a running total
			g.n = e.Count
		}
	}
	if len(order) == 0 {
		return "No events match.\n", nil
	}
	// Warnings first, then newest first, so that clipping loses the least.
	sort.SliceStable(order, func(i, j int) bool {
		if wi, wj := order[i].e.Type == "Warning", order[j].e.Type == "Warning"; wi != wj {
			return wi
		}
		return order[i].last.After(order[j].last)
	})
	var s strings.Builder
	fmt.Fprintf(&s, "%d distinct events. Warnings first, then newest first.\n", len(order))
	for _, g := range order {
		fmt.Fprintf(&s, "%s %s %s x%d first %s last %s: %s\n", g.e.Type, g.e.Reason, g.e.Object, g.n, clock(g.first), clock(g.last), oneLine(g.e.Message, 300))
	}
	return s.String(), nil
}

var (
	reQuoted = regexp.MustCompile(`"[^"]*"`)
	reIDs    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f-]{27}\b|\b(?:0x)?[0-9a-f]*[0-9][0-9a-f]*[a-f][0-9a-f]{5,}\b|\b[0-9a-f]{16,}\b`)
	reNumber = regexp.MustCompile(`\d+(?:[.:,]\d+)*`)
)

// Template replaces the parts of a line that vary, so similar lines group.
func Template(s string) string {
	if len(s) > 600 {
		s = s[:600]
	}
	s = reIDs.ReplaceAllString(s, "<id>")
	s = reNumber.ReplaceAllString(s, "<n>")
	if strings.Count(s, `"`) > 6 { // structured lines: keys matter, long values do not
		s = reQuoted.ReplaceAllStringFunc(s, func(q string) string {
			if len(q) > 60 {
				return `"<text>"`
			}
			return q
		})
	}
	return strings.Join(strings.Fields(s), " ")
}

func (b *Toolbox) searchLogs(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct {
		span
		Service     string `json:"service"`
		Pod         string `json:"pod"`
		Contains    string `json:"contains"`
		MinSeverity string `json:"min_severity"`
		Raw         bool   `json:"raw"`
	}](raw)
	if err != nil {
		return "", err
	}
	w, err := b.window(in.span)
	if err != nil {
		return "", err
	}
	q := telemetry.LogQuery{Window: w, Service: in.Service, Pod: in.Pod, Contains: in.Contains, MinSeverity: in.MinSeverity}
	if in.Raw {
		q.Limit = 60
	}
	lines, partial, err := b.src.Logs.Logs(ctx, q)
	err = b.saw("logs", err)
	if err != nil {
		return "", err
	}
	if len(lines) == 0 {
		return "No log lines match.\n", nil
	}
	var s strings.Builder
	if partial {
		s.WriteString(sampled)
	}
	if in.Raw {
		fmt.Fprintf(&s, "First %d lines, oldest first.\n", len(lines))
		for _, l := range lines {
			fmt.Fprintf(&s, "%s %s %s %s: %s\n", clock(l.Time), orDash(l.Severity), l.Service, l.Pod, oneLine(l.Body, 500))
		}
		return s.String(), nil
	}
	type group struct {
		l             telemetry.LogLine
		before, after int
		first, last   time.Time
	}
	groups := map[string]*group{}
	var order []*group
	perService := map[string]int{}
	for _, l := range lines {
		perService[l.Service]++
		k := l.Service + "\x00" + l.Severity + "\x00" + Template(l.Body)
		g := groups[k]
		if g == nil {
			g = &group{l: l, first: l.Time}
			groups[k] = g
			order = append(order, g)
		}
		g.last = l.Time
		if l.Time.Before(b.healthy) {
			g.before++
		} else {
			g.after++
		}
	}
	// New and growing patterns are the interesting ones.
	bf := math.Max(b.healthy.Sub(w.Start).Minutes(), 1)
	af := math.Max(w.End.Sub(b.healthy).Minutes(), 1)
	score := func(g *group) float64 {
		r := (float64(g.after)/af + 0.05) / (float64(g.before)/bf + 0.05)
		return math.Log2(r)*2 + math.Log2(float64(g.before+g.after)+1) + 4*float64(telemetry.SeverityRank(g.l.Severity))
	}
	sort.SliceStable(order, func(i, j int) bool { return score(order[i]) > score(order[j]) })
	if in.Contains == "" && in.MinSeverity == "" {
		s.WriteString(b.coverage("These logs", lines[0].Time, lines[len(lines)-1].Time))
	}
	fmt.Fprintf(&s, "%d lines, %d patterns. Before and after refer to %s. New, growing and severe patterns first.\nLines by service:", len(lines), len(order), clock(b.healthy))
	for _, k := range sortedKeys(perService) {
		fmt.Fprintf(&s, " %s=%d", orDash(k), perService[k])
	}
	s.WriteString("\n")
	for i, g := range order {
		if i == 40 {
			fmt.Fprintf(&s, "%d more patterns not shown.\n", len(order)-i)
			break
		}
		fmt.Fprintf(&s, "%s %s before=%d after=%d first %s last %s: %s\n", orDash(g.l.Severity), g.l.Service, g.before, g.after, clock(g.first), clock(g.last), oneLine(g.l.Body, 320))
	}
	return s.String(), nil
}

// sampled warns that the backend capped its answer.
const sampled = "The backend returned only a sample, so counts are lower bounds. Narrow the query for exact numbers.\n"

type stats struct {
	n, errs int
	ms      []float64
}

func (s *stats) add(sp telemetry.Span) {
	s.n++
	if sp.Error {
		s.errs++
	}
	s.ms = append(s.ms, float64(sp.Duration)/float64(time.Millisecond))
}

func (s *stats) String() string {
	if s.n == 0 {
		return "no calls"
	}
	return fmt.Sprintf("calls=%d errors=%.1f%% p95=%.0fms", s.n, 100*float64(s.errs)/float64(s.n), quantile(s.ms, 0.95))
}

func quantile(v []float64, q float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	return v[min(int(q*float64(len(v))), len(v)-1)]
}

type edge struct {
	from, to      string
	before, after stats
}

// coverage states which part of the period a signal covers. Without it, a
// recording that stopped early looks like an outage.
func (b *Toolbox) coverage(what string, first, last time.Time) string {
	s := fmt.Sprintf("%s cover %s to %s.", what, clock(first), clock(last))
	if last.Before(b.onset) {
		s += " They end before the incident began, so missing data afterwards is NOT evidence of an outage."
	} else if first.After(b.healthy) {
		s += " They begin too late to show how things looked before the incident, so there is no healthy baseline."
	}
	return s + "\n"
}

func (b *Toolbox) edges(ctx context.Context, split time.Time) ([]*edge, string, error) {
	spans, partial, err := b.src.Traces.Spans(ctx, telemetry.SpanQuery{Window: b.src.Window})
	err = b.saw("traces", err)
	if err != nil {
		return nil, "", err
	}
	if len(spans) == 0 {
		return nil, "", nil
	}
	owner := make(map[string]string, len(spans))
	for _, sp := range spans {
		owner[sp.SpanID] = sp.Service
	}
	hasChild := make(map[string]bool, len(spans))
	for _, sp := range spans {
		if owner[sp.ParentID] != sp.Service {
			hasChild[sp.ParentID] = true
		}
	}
	m := map[[2]string]*edge{}
	for _, sp := range spans {
		from, to := owner[sp.ParentID], sp.Service
		switch from {
		case to:
			// A client call that no other service answered: the callee is down,
			// unreachable or not instrumented.
			if !strings.EqualFold(sp.Kind, "client") || hasChild[sp.SpanID] {
				continue
			}
			to = "(unanswered call) " + oneLine(strings.TrimSpace(sp.Name+" "+sp.Peer), 140)
		case "":
			from = "(entry)"
		}
		k := [2]string{from, to}
		if m[k] == nil {
			m[k] = &edge{from: from, to: to}
		}
		if sp.Time.Before(split) {
			m[k].before.add(sp)
		} else {
			m[k].after.add(sp)
		}
	}
	out := make([]*edge, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].from+"\x00"+out[i].to < out[j].from+"\x00"+out[j].to
	})
	first, last := spans[0].Time, spans[0].Time
	for _, sp := range spans {
		if sp.Time.Before(first) {
			first = sp.Time
		}
		if sp.Time.After(last) {
			last = sp.Time
		}
	}
	cover := b.coverage("Traces", first, last)
	if partial {
		cover = sampled + cover
	}
	return out, cover, nil
}

func (b *Toolbox) serviceMap(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct {
		Service string `json:"service"`
		Split   string `json:"split"`
	}](raw)
	if err != nil {
		return "", err
	}
	split, err := b.split(in.Split)
	if err != nil {
		return "", err
	}
	es, cover, err := b.edges(ctx, split)
	if err != nil {
		return "", err
	}
	var kept []*edge
	for _, e := range es {
		if in.Service == "" || strings.EqualFold(e.from, in.Service) || strings.EqualFold(e.to, in.Service) {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		return "No calls match.\n", nil
	}
	errRate := func(s stats) float64 { return float64(s.errs) / math.Max(float64(s.n), 1) }
	sort.SliceStable(kept, func(i, j int) bool { return errRate(kept[i].after) > errRate(kept[j].after) })
	more := max(0, len(kept)-80)
	kept = kept[:len(kept)-more]
	var s strings.Builder
	fmt.Fprintf(&s, "%sBefore and after refer to %s. Highest error rate first.\n", cover, clock(split))
	for _, e := range kept {
		fmt.Fprintf(&s, "%s -> %s | before %s | after %s\n", e.from, e.to, &e.before, &e.after)
	}
	if more > 0 {
		fmt.Fprintf(&s, "%d more edges not shown.\n", more)
	}
	return s.String(), nil
}

func (b *Toolbox) traceErrors(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct {
		span
		Service string `json:"service"`
	}](raw)
	if err != nil {
		return "", err
	}
	w, err := b.window(in.span)
	if err != nil {
		return "", err
	}
	spans, partial, err := b.src.Traces.Spans(ctx, telemetry.SpanQuery{Window: w})
	err = b.saw("traces", err)
	if err != nil {
		return "", err
	}
	byID := make(map[string]*telemetry.Span, len(spans))
	failedChild := map[string]bool{}
	for i := range spans {
		byID[spans[i].SpanID] = &spans[i]
		if spans[i].Error {
			failedChild[spans[i].ParentID] = true
		}
	}
	type group struct {
		sp          telemetry.Span
		path        string
		n           int
		first, last time.Time
	}
	groups := map[string]*group{}
	total := 0
	for _, sp := range spans {
		if !sp.Error || failedChild[sp.SpanID] || (in.Service != "" && !strings.EqualFold(sp.Service, in.Service)) {
			continue
		}
		total++
		path := []string{sp.Service}
		for p, hops := byID[sp.ParentID], 0; p != nil && hops < 50; p, hops = byID[p.ParentID], hops+1 {
			if p.Service != path[len(path)-1] {
				path = append(path, p.Service)
			}
		}
		for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
			path[i], path[j] = path[j], path[i]
		}
		k := strings.Join(path, " -> ") + "\x00" + sp.Name + "\x00" + sp.Peer + "\x00" + Template(sp.StatusMessage)
		g := groups[k]
		if g == nil {
			g = &group{sp: sp, path: strings.Join(path, " -> "), first: sp.Time}
			groups[k] = g
		}
		g.n++
		g.last = sp.Time
	}
	if total == 0 {
		return "No failing spans match.\n", nil
	}
	keys := sortedKeys(groups)
	sort.SliceStable(keys, func(i, j int) bool { return groups[keys[i]].n > groups[keys[j]].n })
	var s strings.Builder
	if partial {
		s.WriteString(sampled)
	}
	fmt.Fprintf(&s, "%d deepest failing spans in %d groups. Most frequent first.\n", total, len(keys))
	for i, k := range keys {
		if i == 40 {
			fmt.Fprintf(&s, "%d more groups not shown.\n", len(keys)-i)
			break
		}
		g := groups[k]
		fmt.Fprintf(&s, "x%d %s | span %q (%s) | first %s last %s | %s | example trace %s\n", g.n, g.path, oneLine(g.sp.Name, 100), g.sp.Kind, clock(g.first), clock(g.last), orDash(oneLine(strings.TrimSpace(g.sp.Peer+" "+g.sp.StatusMessage), 260)), g.sp.TraceID)
	}
	return s.String(), nil
}

func isCounter(name string) bool {
	return strings.HasSuffix(name, "_total") || strings.HasSuffix(name, "_count") || strings.HasSuffix(name, "_sum") || strings.HasSuffix(name, "_bucket")
}

// rates turns a counter into per-second rates. A drop is a restart.
func rates(p []telemetry.Point) []telemetry.Point {
	var out []telemetry.Point
	for i := 1; i < len(p); i++ {
		dt := p[i].Time.Sub(p[i-1].Time).Seconds()
		d := p[i].Value - p[i-1].Value
		if dt <= 0 {
			continue
		}
		if d < 0 {
			d = p[i].Value
		}
		out = append(out, telemetry.Point{Time: p[i].Time, Value: d / dt})
	}
	return out
}

func (b *Toolbox) queryMetrics(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct {
		span
		Target string `json:"target"`
		Metric string `json:"metric"`
		Split  string `json:"split"`
		Points bool   `json:"points"`
	}](raw)
	if err != nil {
		return "", err
	}
	if in.Target == "" {
		return "", errors.New("target is required")
	}
	w, err := b.window(in.span)
	if err != nil {
		return "", err
	}
	split, err := b.split(in.Split)
	if err != nil {
		return "", err
	}
	series, err := b.src.Metrics.Metrics(ctx, telemetry.MetricQuery{Window: w, Target: in.Target, Metric: in.Metric})
	err = b.saw("metrics", err)
	if err != nil {
		return "", err
	}
	type line struct {
		text   string
		change float64
	}
	var lines []line
	buckets := 0
	seen := map[string]bool{}
	for _, sr := range series {
		if strings.HasSuffix(sr.Metric, "_bucket") && !strings.Contains(in.Metric, "bucket") {
			buckets++
			continue
		}
		pts, unit := sr.Points, ""
		if isCounter(sr.Metric) {
			pts, unit = rates(pts), "/s"
		}
		if len(pts) == 0 {
			continue
		}
		var bs, as []float64
		peak := math.Inf(-1)
		for _, p := range pts {
			if p.Time.Before(split) {
				bs = append(bs, p.Value)
			} else {
				as = append(as, p.Value)
				peak = math.Max(peak, p.Value)
			}
		}
		text := snapshot.SeriesKey(sr.Metric, sr.Labels)
		var change float64
		if in.Points {
			text += unit + ":" + samples(pts)
		} else {
			switch {
			case len(as) == 0:
				text += fmt.Sprintf("%s before avg %s | no samples after, last sample %s", unit, num(mean(bs)), clock(pts[len(pts)-1].Time))
				change = 100
			case len(bs) == 0:
				text += fmt.Sprintf("%s no samples before, first sample %s | after avg %s max %s", unit, clock(pts[0].Time), num(mean(as)), num(peak))
				change = 50
			default:
				mb, ma := mean(bs), mean(as)
				text += fmt.Sprintf("%s before avg %s | after avg %s max %s", unit, num(mb), num(ma), num(peak))
				eps := math.Max(math.Abs(mb), math.Abs(ma))*0.01 + 1e-9
				change = math.Abs(math.Log2((math.Abs(ma) + eps) / (math.Abs(mb) + eps)))
			}
		}
		if !seen[text] {
			seen[text] = true
			lines = append(lines, line{text, change})
		}
	}
	if len(lines) == 0 {
		if buckets > 0 {
			return fmt.Sprintf("Only %d histogram bucket series match. Use service_map for latency.\n", buckets), nil
		}
		return "No metrics match.\n", nil
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].change > lines[j].change })
	limit := 40
	if in.Points {
		limit = 12
	}
	var s strings.Builder
	fmt.Fprintf(&s, "%d series. Before and after refer to %s. Biggest change first.\n", len(lines), clock(split))
	for i, l := range lines {
		if i == limit {
			fmt.Fprintf(&s, "%d more series not shown.\n", len(lines)-i)
			break
		}
		s.WriteString(l.text + "\n")
	}
	return s.String(), nil
}

func (b *Toolbox) runPromQL(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct {
		span
		Expr string `json:"expr"`
	}](raw)
	if err != nil {
		return "", err
	}
	w, err := b.window(in.span)
	if err != nil {
		return "", err
	}
	series, err := b.src.Metrics.(telemetry.PromQLSource).PromQL(ctx, w, in.Expr)
	if err != nil {
		return "", err
	}
	if len(series) == 0 {
		return "The query returned no series.\n", nil
	}
	var s strings.Builder
	for i, sr := range series {
		if i == 20 {
			fmt.Fprintf(&s, "%d more series not shown.\n", len(series)-i)
			break
		}
		s.WriteString(snapshot.SeriesKey(sr.Metric, sr.Labels) + ":" + samples(sr.Points) + "\n")
	}
	return s.String(), nil
}

// samples thins a series to about 24 points.
func samples(p []telemetry.Point) string {
	var s strings.Builder
	for i := 0; i < len(p); i += max(1, len(p)/24) {
		s.WriteString(" " + p[i].Time.UTC().Format("15:04:05") + "=" + num(p[i].Value))
	}
	return s.String()
}

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	t := 0.0
	for _, x := range v {
		t += x
	}
	return t / float64(len(v))
}

func num(v float64) string {
	switch a := math.Abs(v); {
	case v == math.Trunc(v) && a < 1e6:
		return fmt.Sprintf("%.0f", v)
	case a >= 1e9:
		return fmt.Sprintf("%.2fG", v/1e9)
	case a >= 1e6:
		return fmt.Sprintf("%.1fM", v/1e6)
	case a >= 1:
		return fmt.Sprintf("%.2f", v)
	}
	return fmt.Sprintf("%.4g", v)
}

func (b *Toolbox) listCommits(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[span](raw)
	if err != nil {
		return "", err
	}
	w := telemetry.Window{Start: b.onset.Add(-7 * 24 * time.Hour), End: b.src.Window.End}
	if in.Start != "" || in.End != "" {
		if w, err = b.window(in); err != nil {
			return "", err
		}
	}
	cs, err := b.src.Commits.Commits(ctx, w)
	err = b.saw("commits", err)
	if err != nil {
		return "", err
	}
	if len(cs) == 0 {
		return "No commits in this period.\n", nil
	}
	var s strings.Builder
	for _, c := range cs {
		fmt.Fprintf(&s, "%s %s %s by %s: %s [%s]\n", clock(c.Time), c.Repo, c.Hash, c.Author, oneLine(c.Subject, 160), oneLine(strings.Join(c.Files, ", "), 300))
	}
	return s.String(), nil
}

func (b *Toolbox) showCommit(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct{ Repo, Hash string }](raw)
	if err != nil {
		return "", err
	}
	return b.src.Commits.Patch(ctx, in.Repo, in.Hash)
}

func (b *Toolbox) captureProfile(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct{ Target, Kind string }](raw)
	if err != nil {
		return "", err
	}
	return b.src.Profiles.Top(ctx, in.Target, in.Kind, 15)
}

func (b *Toolbox) readEvidence(_ context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct{ ID string }](raw)
	if err != nil {
		return "", err
	}
	e, ok := b.ledger.Get(in.ID)
	if !ok {
		return "", fmt.Errorf("evidence %q does not exist", in.ID)
	}
	return fmt.Sprintf("[evidence %s] %s %s\n%s", e.ID, e.Tool, e.Input, e.Output), nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
