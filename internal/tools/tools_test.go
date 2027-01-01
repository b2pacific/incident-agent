package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/b2pacific/incident-agent/internal/fixture"
	"github.com/b2pacific/incident-agent/internal/snapshot"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func box(t *testing.T) (*Toolbox, *Ledger) {
	t.Helper()
	dir := t.TempDir()
	if err := fixture.Write(dir); err != nil {
		t.Fatal(err)
	}
	src, err := snapshot.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l := &Ledger{}
	b, err := New(context.Background(), src, l)
	if err != nil {
		t.Fatal(err)
	}
	return b, l
}

func TestToolsFindTheStory(t *testing.T) {
	b, _ := box(t)
	if !b.Onset().Equal(fixture.Onset) {
		t.Errorf("onset = %v, want %v", b.Onset(), fixture.Onset)
	}
	for _, c := range []struct{ tool, in, want string }{
		{"list_alerts", `{}`, "First workload alert: 2026-01-15T10:07:00Z"},
		{"list_alerts", `{}`, "say nothing about a workload: Watchdog"},
		{"object_changes", `{}`, "data.DB_POOL_SIZE: 50 -> 2"},
		{"object_changes", `{"end":"10:00"}`, "No creations, deletions or edits"},
		{"list_objects", `{"kind":"Deployment"}`, "shop/Deployment/cart"},
		{"related_objects", `{"entity":"shop/Deployment/cart"}`, "uses shop/ConfigMap/cart-config"},
		{"related_objects", `{"entity":"shop/Deployment/cart"}`, "exposed by shop/Service/cart"},
		{"related_objects", `{"entity":"shop/ConfigMap/cart-config"}`, "used by shop/Deployment/cart"},
		{"get_object", `{"entity":"shop/ConfigMap/cart-config"}`, "data.DB_POOL_SIZE: 2"},
		{"list_alerts", `{}`, "before and after 2026-01-15T10:02:00Z"},
		{"object_changes", `{"start":"10:15"}`, "9 earlier and 0 later changes are outside this period"},
		{"object_changes", `{}`, "between 2026-01-15T10:00:00Z and 2026-01-15T10:10:00Z EDITED shop/ConfigMap/cart-config"},
		{"search_logs", `{"min_severity":"error"}`, "ERROR cart before=0 after=138"},
		{"search_logs", `{"service":"cart","raw":true}`, "pool exhausted"},
		{"search_events", `{"warnings_only":true}`, "OOMKilling shop/Pod/ads-6d5f-x1"},
		{"service_map", `{}`, "frontend -> cart | before calls=128 errors=0.0%"},
		{"trace_errors", `{}`, "x69 frontend -> cart"},
		{"query_metrics", `{"target":"cart"}`, "request_errors_total{container=\"cart\",namespace=\"shop\",pod_name=\"cart-7c9b-q2\"}/s before avg 0 | after avg 0.4138"},
		{"query_metrics", `{"target":"cart","metric":"db_","points":true}`, "10:08:00=2"},
	} {
		got, isErr := b.Call(context.Background(), "test", c.tool, json.RawMessage(c.in))
		if isErr || !strings.Contains(got, c.want) {
			t.Errorf("%s %s: missing %q in\n%s", c.tool, c.in, c.want, got)
		}
	}
}

func TestSecretsNeverReachTheModel(t *testing.T) {
	b, _ := box(t)
	for _, in := range []string{"shop/Secret/cart-db", "shop/Deployment/cart"} {
		got, _ := b.Call(context.Background(), "test", "get_object", json.RawMessage(`{"entity":"`+in+`"}`))
		if strings.Contains(got, "hunter") || strings.Contains(got, "aHVudGVy") || !strings.Contains(got, "[REDACTED]") {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestBadCallsAreErrorsAndNotEvidence(t *testing.T) {
	b, l := box(t)
	for tool, in := range map[string]string{
		"rm": `{}`, "search_logs": `{"servce":"cart"}`, "get_object": `{"entity":"cart"}`,
		"related_objects": `{"entity":"shop/Deployment/nope"}`, "query_metrics": `{}`, "list_alerts": `{"start":"yesterday"}`,
		"search_events": `{"start":"11:00","end":"10:00"}`, "read_evidence": `{"id":"E99"}`,
	} {
		if got, isErr := b.Call(context.Background(), "test", tool, json.RawMessage(in)); !isErr {
			t.Errorf("%s %s succeeded: %s", tool, in, got)
		}
	}
	if n := len(l.All()); n != 0 {
		t.Errorf("%d failed calls were recorded as evidence", n)
	}
}

func TestCheckQuote(t *testing.T) {
	b, l := box(t)
	b.Call(context.Background(), "test", "object_changes", nil)
	for _, c := range []struct {
		id, quote string
		ok        bool
	}{
		{"E1", "data.DB_POOL_SIZE: 50 -> 2", true},
		{"e1", "data.db_pool_size:   50 ->\n2", true},
		{"E1", "data.DB_POOL_SIZE: 50 -> 3", false},
		{"E1", "50 -> 2", false},
		{"E2", "data.DB_POOL_SIZE: 50 -> 2", false},
	} {
		if err := l.CheckQuote(c.id, c.quote); (err == nil) != c.ok {
			t.Errorf("CheckQuote(%q, %q) = %v", c.id, c.quote, err)
		}
	}
}

func TestHasEntity(t *testing.T) {
	b, _ := box(t)
	for name, want := range map[string]bool{
		fixture.Cause: true, "shop/Pod/cart-7c9b-q2": true, "shop/Pod/cart": false,
		"other/ConfigMap/cart-config": false, "shop/ConfigMap/cart": false,
	} {
		e, err := telemetry.ParseEntity(name)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := b.HasEntity(context.Background(), e); err != nil || got != want {
			t.Errorf("HasEntity(%s) = %v, %v", name, got, err)
		}
	}
}

func TestTemplateGroupsVariants(t *testing.T) {
	a := Template("user 8ac902de-d9db-11f0-b64f-d6fa062984b0 took 31ms from 10.0.0.1:80")
	if b := Template("user 1bc902de-d9db-11f0-b64f-d6fa062984b1 took 7ms from 10.0.0.9:81"); a != b {
		t.Errorf("%q != %q", a, b)
	}
	if Template("connection refused") == Template("connection reset") {
		t.Error("different messages share a template")
	}
}

// fake is a source with fixed answers.
type fake struct {
	objs   []telemetry.Object
	gaps   []string
	lines  []telemetry.LogLine
	alerts []telemetry.Alert
	events []telemetry.Event
}

func (f fake) Objects(context.Context, telemetry.ObjectQuery) ([]telemetry.Object, error) {
	return f.objs, nil
}
func (f fake) Gaps() []string { return f.gaps }
func (f fake) Logs(context.Context, telemetry.LogQuery) ([]telemetry.LogLine, bool, error) {
	return f.lines, false, nil
}
func (f fake) Alerts(context.Context, telemetry.Window) ([]telemetry.Alert, error) {
	return f.alerts, nil
}
func (f fake) Events(context.Context, telemetry.EventQuery) ([]telemetry.Event, error) {
	return f.events, nil
}

var midnight = time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)

func fakeBox(t *testing.T, f fake) *Toolbox {
	t.Helper()
	b, err := New(context.Background(), telemetry.Sources{Window: telemetry.Window{Start: midnight.Add(-time.Hour), End: midnight.Add(time.Hour)},
		Objects: f, Logs: f, Alerts: f, Events: f}, &Ledger{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func use(t *testing.T, b *Toolbox, tool, in string) string {
	t.Helper()
	got, isErr := b.Call(context.Background(), "test", tool, json.RawMessage(in))
	if isErr {
		t.Fatalf("%s: %s", tool, got)
	}
	return got
}

func TestChangedCredentialsAreReportedButNotShown(t *testing.T) {
	var f fake
	for i, v := range []string{"oldhunter", "newhunter"} {
		at := midnight.Add(time.Duration(i) * time.Minute)
		f.objs = append(f.objs,
			telemetry.Object{Entity: telemetry.Entity{Namespace: "s", Kind: "ConfigMap", Name: "c"}, Seen: at, Body: json.RawMessage(`{"data":{"DB_PASSWORD":"` + v + `","same":"x"}}`)},
			telemetry.Object{Entity: telemetry.Entity{Namespace: "s", Kind: "Deployment", Name: "d"}, Seen: at, Body: json.RawMessage(`{"spec":{"env":[{"name":"DB_TOKEN","value":"` + v + `"}]}}`)})
	}
	got := use(t, fakeBox(t, f), "object_changes", `{}`)
	if strings.Contains(got, "hunter") || strings.Count(got, "(the value changed, but is masked)") != 2 {
		t.Errorf("got %s", got)
	}
}

func TestUnreadableKindsAreNamed(t *testing.T) {
	b := fakeBox(t, fake{gaps: []string{"widgets: webhook failed"}})
	for _, tool := range []string{"list_objects", "object_changes"} {
		if got := use(t, b, tool, `{}`); !strings.Contains(got, "could not be read and are missing below: widgets") {
			t.Errorf("%s: %s", tool, got)
		}
	}
}

func TestTimesAcrossMidnight(t *testing.T) {
	b := fakeBox(t, fake{})
	b.onset = midnight.Add(5 * time.Minute)
	for in, want := range map[string]time.Time{"23:50": midnight.Add(-10 * time.Minute), "00:20": midnight.Add(20 * time.Minute), "22:30": midnight.Add(-90 * time.Minute)} {
		if got, err := b.time(in); err != nil || !got.Equal(want) {
			t.Errorf("%s = %v, %v; want %v", in, got, err, want)
		}
	}
}

func TestTerminalCodesAreRemoved(t *testing.T) {
	line := telemetry.LogLine{Time: midnight, Service: "cart", Body: "\x1b[31mpool\x1b[0m is exhausted, pass\x1b[1mword=hunter22 \x1b]0;title\x07{\"m\":\"\\u001b[32mdone\"} end"}
	b := fakeBox(t, fake{lines: []telemetry.LogLine{line}})
	got := use(t, b, "search_logs", `{"raw":true}`)
	if strings.ContainsAny(got, "\x1b\x07") || strings.Contains(got, "hunter22") || !strings.Contains(got, `{"m":"done"} end`) {
		t.Errorf("got %q", got)
	}
	if err := b.ledger.CheckQuote("E1", "pool is exhausted"); err != nil {
		t.Error(err)
	}
}

func TestReadEvidenceShowsAllOfIt(t *testing.T) {
	b := fakeBox(t, fake{})
	e := b.ledger.Add("x", "t", json.RawMessage("{}"), clip(strings.Repeat("some line of text\n", 2000), MaxOutput))
	if got := use(t, b, "read_evidence", `{"id":"E1"}`); !strings.HasSuffix(got, e.Output) {
		t.Errorf("the end is missing: %s", got[len(got)-80:])
	}
}

func TestBeginningsAreHonest(t *testing.T) {
	b := fakeBox(t, fake{
		alerts: []telemetry.Alert{{Name: "Old", ActiveAt: midnight.Add(-time.Hour), LastSeen: midnight}, {Name: "New", ActiveAt: midnight, LastSeen: midnight}},
		events: []telemetry.Event{{First: midnight.Add(-30 * time.Minute), Time: midnight, Reason: "BackOff", Count: 50}},
	})
	got := use(t, b, "list_alerts", `{}`)
	if !strings.Contains(got, "Old [] began at or before 2026-01-14T23:00:00Z") || !strings.Contains(got, "New [] began 2026-01-15T00:00:00Z") {
		t.Errorf("got %s", got)
	}
	if got := use(t, b, "search_events", `{}`); !strings.Contains(got, "x50 first 2026-01-14T23:30:00Z last 2026-01-15T00:00:00Z") {
		t.Errorf("got %s", got)
	}
}

// broken fails until it is repaired.
type broken struct {
	fake
	err error
}

func (b *broken) Alerts(context.Context, telemetry.Window) ([]telemetry.Alert, error) {
	return nil, b.err
}
func (b *broken) Objects(context.Context, telemetry.ObjectQuery) ([]telemetry.Object, error) {
	return nil, b.err
}

func TestOneBrokenSourceDoesNotStopTheOthers(t *testing.T) {
	ctx := context.Background()
	src := &broken{err: errors.New("connection refused, password=hunter22"), fake: fake{lines: []telemetry.LogLine{{Time: midnight, Service: "cart", Body: "pool exhausted"}}}}
	s := telemetry.Sources{Window: telemetry.Window{Start: midnight.Add(-time.Hour), End: midnight.Add(time.Hour)}, Alerts: src, Objects: src, Logs: src}
	b, err := New(ctx, s, &Ledger{})
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Timing(); !strings.Contains(got, "alerts could not be read") || strings.Contains(got, "refused") {
		t.Errorf("timing = %s", got)
	}
	use(t, b, "search_logs", `{}`)
	if got, isErr := b.Call(ctx, "test", "list_objects", nil); !isErr || !strings.Contains(got, "Go on with the other tools") {
		t.Errorf("list_objects = %s", got)
	}
	if got := strings.Join(b.Down(), " "); !strings.Contains(got, "alerts (") || !strings.Contains(got, "objects (") || strings.Contains(got, "hunter22") {
		t.Errorf("down = %s", got)
	}
	for name, want := range map[string]bool{"cart": true, "nope": false} { // the log mentions cart
		if ok, err := b.HasEntity(ctx, telemetry.Entity{Namespace: "s", Kind: "Deployment", Name: name}); err != nil || ok != want {
			t.Errorf("HasEntity(%s) = %v, %v", name, ok, err)
		}
	}
	src.err = nil
	use(t, b, "list_objects", `{}`)
	use(t, b, "list_alerts", `{}`)
	if d := b.Down(); len(d) != 0 {
		t.Errorf("after the repair, down = %v", d)
	}
	src.err = errors.New("refused")
	s.Began = midnight.Add(20 * time.Minute)
	if b, err = New(ctx, s, &Ledger{}); err != nil || !b.Onset().Equal(s.Began) || !strings.Contains(b.Timing(), "reported to have begun at 2026-01-15T00:20:00Z") {
		t.Errorf("onset = %v, %v", b.Onset(), err)
	}
	s.Objects, s.Logs = nil, nil
	if _, err := New(ctx, s, &Ledger{}); err == nil {
		t.Error("nothing else can be read, but there was no error")
	}
}
