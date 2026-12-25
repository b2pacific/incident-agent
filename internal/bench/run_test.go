package bench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/fixture"
	"github.com/b2pacific/incident-agent/internal/llm"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func TestRunResumesAndReports(t *testing.T) {
	data, out := t.TempDir(), t.TempDir()
	for _, n := range []int{1, 2} { // one dev, one held-out
		if err := fixture.Write(SnapshotDir(data, n)); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(data, "truth"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(TruthPath(data, n), []byte("groups: [{id: c, kind: ConfigMap, namespace: shop, filter: [cart-config], root_cause: true}]"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	p := Plan{Data: data, Out: out, Variant: "v", Scenarios: []int{1, 2}, Repeats: 2, Investigate: func(context.Context, telemetry.Sources) (*agent.Result, error) {
		calls++
		if calls == 2 {
			return &agent.Result{Turns: 8, CostUSD: 3, CostKnown: true}, errors.New("network")
		}
		return &agent.Result{Turns: 4, CostUSD: 1, CostKnown: true, Diagnosis: agent.Diagnosis{Outcome: agent.Found, Causes: []agent.Cause{{Entity: fixture.Cause}}}}, nil
	}}
	if err := Run(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	lines, _, err := Report(data, out)
	if err != nil || len(lines) != 2 || lines[0].Split != "dev" || lines[0].Score != 0.5 || lines[0].Errors != 1 || lines[0].NoAnswer != 0 || lines[0].Cost != 2 || lines[1].Score != 1 {
		t.Fatalf("lines = %+v, %v; want the failed run to score 0, keep its cost and not count as no answer", lines, err)
	}
	if err := Run(context.Background(), p); err != nil || calls != 5 {
		t.Errorf("calls = %d, %v; want only the failed run repeated", calls, err)
	}
	lines, details, err := Report(data, out)
	if err != nil || lines[0].Score != 1 || lines[0].Cost != 1 || !strings.Contains(Markdown(lines, details), "| v | dev | 1 | 2 | 100% (100% to 100%) | 100% of 1 scenarios |") {
		t.Errorf("%v\n%s", err, Markdown(lines, details))
	}
}

func TestRunStopsAtTheUsageLimit(t *testing.T) {
	data, out := t.TempDir(), t.TempDir()
	if err := fixture.Write(SnapshotDir(data, 1)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(data, "truth"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(TruthPath(data, 1), []byte("groups: [{id: c, kind: Pod, filter: [x], root_cause: true}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	p := Plan{Data: data, Out: out, Variant: "v", Scenarios: []int{1}, Repeats: 3, Investigate: func(context.Context, telemetry.Sources) (*agent.Result, error) {
		calls++
		return nil, fmt.Errorf("provider: %w", llm.ErrLimit)
	}}
	if err := Run(context.Background(), p); !errors.Is(err, llm.ErrLimit) || calls != 1 {
		t.Errorf("%d calls, %v; want it to stop at once", calls, err)
	}
}

func TestFetchKeepsTheAnswerAwayFromTheSnapshot(t *testing.T) {
	files := map[string]string{"ground_truth.yaml": "truth", "otel_logs_raw.tsv": "logs", "alerts/a:1.json": "[]", "metrics/m.tsv": "m", "assertion.json": "hint"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			var l []string
			for p, c := range files {
				l = append(l, fmt.Sprintf(`{"type":"file","path":"sre/Scenario-2/%s","size":%d}`, p, len(c)))
			}
			fmt.Fprintf(w, "[%s]", strings.Join(l, ","))
			return
		}
		_, name, _ := strings.Cut(r.URL.Path, "Scenario-2/")
		fmt.Fprint(w, files[name])
	}))
	defer srv.Close()
	old := Hub
	Hub = srv.URL
	defer func() { Hub = old }()
	data := t.TempDir()
	if err := Fetch(context.Background(), data, []int{2}, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := filepath.WalkDir(data, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(data, p)
			got = append(got, rel)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := "snapshots/Scenario-2/alerts/a:1.json snapshots/Scenario-2/otel_logs_raw.tsv truth/Scenario-2.yaml"
	if strings.Join(got, " ") != want {
		t.Errorf("files = %v, want %s", got, want)
	}
}
