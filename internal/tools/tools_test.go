package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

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
