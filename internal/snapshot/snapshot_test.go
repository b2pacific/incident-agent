package snapshot

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sample(t *testing.T) string {
	dir := t.TempDir()
	write(t, dir, "alerts/alerts_at_2025-12-15T17-30-09.384366.json", `[{"labels":{"alertname":"Err"},"state":"pending","activeAt":"2025-12-15T17:29:00Z"}]`)
	write(t, dir, "alerts/alerts_in_alerting_state_2025-12-15T175345.105640Z.json", `{"data":{"alerts":[{"labels":{"alertname":"Err"},"state":"firing","activeAt":"2025-12-15T17:29:00Z"}]}}`)
	write(t, dir, eventsFile, "timestamp\tnamespace\tevent_type\treason\tmessage\tevent_time\tevent_count\tevent_kind\tobject_kind\tobject_name\tobject_namespace\tsource_component\n"+
		"2025-12-15 17:30:00.5\tx\tADDED\tFailed\t\t\t1\tNormal\t\t\t\t\n"+
		"2025-12-15 17:30:00.5\tx\tADDED\tFailed\tboom\t2025-12-15T17:30:00Z\t3\tWarning\tPod\tcart-1\tshop\tkubelet\n")
	write(t, dir, tracesFile, "timestamp\ttrace_id\tspan_id\tparent_span_id\tservice_name\tspan_name\tspan_kind\tstatus_code\tstatus_message\tduration_ms\n"+
		"2025-12-15 17:30:01\tt1\ta\t\tcart\tGET\tServer\tError\t\"line one\n\tline \"\"two\"\"\"\t12.5\n")
	write(t, dir, "metrics/pod_cart-1_raw.tsv", "metric_name\ttimestamp\tvalue\tpod_name\tnamespace\ttags\n"+
		"cpu\t2025-12-15 17:30:00\t1\tcart-1\tshop\t{'container': 'a', 'endpoint': 'x'}\n"+
		"cpu\t2025-12-15 17:30:00\t1\tcart-1\tshop\t{'container': 'a', 'endpoint': 'x'}\n"+
		"cpu\t2025-12-15 17:31:00\t2\tcart-1\tshop\t{'container': 'a', 'endpoint': 'x'}\n"+
		"cpu\t2025-12-15 17:30:00\t9\tcart-1\tshop\t{'container': 'a', 'endpoint': 'y'}\n")
	write(t, dir, "ground_truth.yaml", "answer: secret")
	return dir
}

func TestReadsEverySignal(t *testing.T) {
	ctx := context.Background()
	src, err := Open(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	if src.Logs != nil || src.Objects != nil {
		t.Error("signals without a file must not be offered")
	}
	alerts, err := src.Alerts.Alerts(ctx, telemetry.Window{})
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts = %v, %v; want one merged alert", alerts, err)
	}
	if want := time.Date(2025, 12, 15, 17, 53, 45, 105640000, time.UTC); alerts[0].State != "firing" || !alerts[0].LastSeen.Equal(want) {
		t.Errorf("alert = %+v, want last seen %v", alerts[0], want)
	}
	events, err := src.Events.Events(ctx, telemetry.EventQuery{WarningsOnly: true})
	if err != nil || len(events) != 1 || events[0].Object.String() != "shop/Pod/cart-1" || events[0].Count != 3 {
		t.Errorf("events = %+v, %v", events, err)
	}
	spans, _, err := src.Traces.Spans(ctx, telemetry.SpanQuery{})
	if err != nil || len(spans) != 1 || spans[0].StatusMessage != "line one\n\tline \"two\"" || spans[0].Duration != 12500*time.Microsecond {
		t.Errorf("spans = %+v, %v", spans, err)
	}
	series, err := src.Metrics.Metrics(ctx, telemetry.MetricQuery{Target: "cart"})
	if err != nil || len(series) != 2 || len(series[0].Points) != 2 {
		t.Errorf("series = %+v, %v; want two series, duplicates dropped", series, err)
	}
}

func TestOpenRejectsUselessDirectories(t *testing.T) {
	for _, dir := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")} {
		if _, err := Open(dir); err == nil {
			t.Errorf("Open(%s) succeeded", dir)
		}
	}
}
