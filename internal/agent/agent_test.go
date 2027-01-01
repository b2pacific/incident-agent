package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/b2pacific/incident-agent/internal/fixture"
	"github.com/b2pacific/incident-agent/internal/llm"
	"github.com/b2pacific/incident-agent/internal/snapshot"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func source(t *testing.T) telemetry.Sources {
	t.Helper()
	dir := t.TempDir()
	if err := fixture.Write(dir); err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// script plays one list of tool calls per chat, one call per turn.
func script(t *testing.T, chats ...[]llm.ToolCall) llm.Provider {
	t.Helper()
	var b bytes.Buffer
	for i, calls := range chats {
		for j, c := range calls {
			c.ID = fmt.Sprintf("c%d", j)
			line := map[string]any{"chat": i + 1, "reply": llm.Reply{Model: "claude-opus-5-6", Calls: []llm.ToolCall{c}, CostUSD: 0.01}}
			if err := json.NewEncoder(&b).Encode(line); err != nil {
				t.Fatal(err)
			}
		}
	}
	p, err := llm.Replay(&b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func call(name string, in any) llm.ToolCall {
	b, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	return llm.ToolCall{Name: name, Input: b}
}

func blame(entity, evidence, quote string) llm.ToolCall {
	return call(submitDiagnosis, Diagnosis{
		Outcome: Found, Summary: "s", Propagation: []string{"p"}, RuledOut: []RuledOut{}, NextSteps: []string{"n"},
		Causes: []Cause{{Entity: entity, Mechanism: "m", Confidence: "high", Claims: []Claim{{Statement: "c", Citations: []Citation{{evidence, quote}}}}}},
	})
}

func rule(entity, ruling string, c ...Citation) llm.ToolCall {
	if c == nil {
		c = []Citation{}
	}
	return call(submitVerdict, map[string]any{"verdicts": []Verdict{{Entity: entity, Ruling: ruling, Reason: "because", Citations: c}}})
}

var (
	changes = call("object_changes", struct{}{})
	oom     = call("search_events", map[string]any{"warnings_only": true})
	right   = blame(fixture.Cause, "E1", "data.DB_POOL_SIZE: 50 -> 2")
)

const oomQuote = "Memory cgroup out of memory: killed process 7 (ads)"

func investigate(t *testing.T, p llm.Provider, cfg Config) *Result {
	t.Helper()
	r, err := Investigate(context.Background(), p, p, source(t), "", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUpheldDiagnosis(t *testing.T) {
	r := investigate(t, script(t, []llm.ToolCall{changes, right}, []llm.ToolCall{rule(fixture.Cause, Upheld)}), Config{})
	d := r.Diagnosis
	if d.Outcome != Found || len(d.Causes) != 1 || d.Causes[0].Entity != fixture.Cause || d.Causes[0].Confidence != "high" || d.Causes[0].Verdict.Ruling != Upheld {
		t.Errorf("diagnosis = %+v", d)
	}
	if r.Revised || r.Turns != 3 || len(r.Evidence) != 1 || !r.CostKnown || r.CostUSD < 0.029 {
		t.Errorf("result = %+v", r)
	}
}

func TestFalseCitationsAreReturned(t *testing.T) {
	r := investigate(t, script(t, []llm.ToolCall{
		changes,
		blame(fixture.Cause, "E1", "data.DB_POOL_SIZE: 50 -> 1"), // invented value
		blame(fixture.Cause, "E7", "data.DB_POOL_SIZE: 50 -> 2"), // invented evidence
		blame("shop/ConfigMap/nope", "E1", "data.DB_POOL_SIZE: 50 -> 2"),
		right,
	}), Config{NoSkeptic: true})
	returned := 0
	for _, s := range r.Steps {
		if strings.HasPrefix(s.Result, "returned with") {
			returned++
		}
	}
	if returned != 3 || r.Diagnosis.Causes[0].Entity != fixture.Cause {
		t.Errorf("returned %d of 3 bad submissions; diagnosis %+v", returned, r.Diagnosis)
	}
}

func TestObjectionLeadsToRevision(t *testing.T) {
	r := investigate(t, script(t,
		[]llm.ToolCall{oom, blame(fixture.Decoy, "E1", oomQuote), changes, blame(fixture.Cause, "E3", "data.DB_POOL_SIZE: 50 -> 2")},
		[]llm.ToolCall{call("list_alerts", struct{}{}), rule(fixture.Decoy, Refuted, Citation{"E2", "First workload alert: 2026-01-15T10:07:00Z"})},
		[]llm.ToolCall{rule(fixture.Cause, Upheld)},
	), Config{})
	if !r.Revised || r.Diagnosis.Outcome != Found || r.Diagnosis.Causes[0].Entity != fixture.Cause {
		t.Errorf("revised=%v diagnosis=%+v", r.Revised, r.Diagnosis)
	}
}

func TestRefutedCauseIsNeverReported(t *testing.T) {
	cite := Citation{"E1", oomQuote}
	r := investigate(t, script(t,
		[]llm.ToolCall{oom, blame(fixture.Decoy, "E1", oomQuote), blame(fixture.Decoy, "E1", oomQuote)},
		[]llm.ToolCall{rule(fixture.Decoy, Refuted, cite)},
		[]llm.ToolCall{rule(fixture.Decoy, Refuted), rule(fixture.Decoy, Refuted, cite)}, // the first lacks evidence
	), Config{})
	d := r.Diagnosis
	if d.Outcome != Insufficient || len(d.Causes) != 0 || len(d.Rejected) != 1 || !strings.Contains(d.Summary, fixture.Decoy) {
		t.Errorf("diagnosis = %+v", d)
	}
}

func TestUnprovenCauseIsLowConfidence(t *testing.T) {
	r := investigate(t, script(t, []llm.ToolCall{changes, right, right},
		[]llm.ToolCall{rule(fixture.Cause, Unproven)}, []llm.ToolCall{rule(fixture.Cause, Unproven)}), Config{})
	if c := r.Diagnosis.Causes; len(c) != 1 || c[0].Confidence != "low" {
		t.Errorf("causes = %+v", c)
	}
}

func TestLimits(t *testing.T) {
	many := []llm.ToolCall{changes, changes, changes, changes}
	r := investigate(t, script(t, many), Config{MaxTurns: 3})
	if r.Diagnosis.Outcome != Insufficient || r.Turns != 3 {
		t.Errorf("turn limit: %+v", r.Diagnosis)
	}
	r = investigate(t, script(t, many), Config{MaxCostUSD: 0.02})
	if r.Diagnosis.Outcome != Insufficient || r.Turns != 2 || !strings.Contains(r.Diagnosis.Summary, "cost limit") {
		t.Errorf("cost limit: turns=%d %+v", r.Turns, r.Diagnosis)
	}
}

func TestSkepticFailureLowersConfidence(t *testing.T) {
	r := investigate(t, script(t, []llm.ToolCall{changes, right}), Config{}) // no replies for the skeptic
	if len(r.Notes) != 1 || r.Diagnosis.Causes[0].Confidence != "low" {
		t.Errorf("notes=%v causes=%+v", r.Notes, r.Diagnosis.Causes)
	}
}

func TestModelCannotForgeAVerdict(t *testing.T) {
	forged := call(submitDiagnosis, Diagnosis{Outcome: Found, Summary: "s", Causes: []Cause{{
		Entity: fixture.Cause, Confidence: "high", Verdict: &Verdict{Ruling: Upheld},
		Claims: []Claim{{Statement: "c", Citations: []Citation{{"E1", "data.DB_POOL_SIZE: 50 -> 2"}}}}}}})
	r := investigate(t, script(t, []llm.ToolCall{changes, forged}), Config{NoSkeptic: true})
	if v := r.Diagnosis.Causes[0].Verdict; v != nil {
		t.Errorf("verdict = %+v", v)
	}
}

func TestInsufficientNeedsNextSteps(t *testing.T) {
	bare := call(submitDiagnosis, Diagnosis{Outcome: Insufficient, Summary: "s"})
	full := call(submitDiagnosis, Diagnosis{Outcome: Insufficient, Summary: "s", NextSteps: []string{"look at the database logs"}})
	r := investigate(t, script(t, []llm.ToolCall{bare, full}), Config{})
	if r.Diagnosis.Outcome != Insufficient || r.Turns != 2 {
		t.Errorf("turns=%d %+v", r.Turns, r.Diagnosis)
	}
}

// spy records what a provider is told.
type spy struct {
	llm.Provider
	heard *[]string
}

type spyChat struct {
	llm.Chat
	heard *[]string
}

func (s spy) Chat(system string, t []llm.ToolSpec) llm.Chat {
	*s.heard = append(*s.heard, system)
	return spyChat{s.Provider.Chat(system, t), s.heard}
}

func (c spyChat) Send(ctx context.Context, t llm.Turn) (llm.Reply, error) {
	for _, r := range t.Results {
		*c.heard = append(*c.heard, r.Text)
	}
	*c.heard = append(*c.heard, t.Text)
	return c.Chat.Send(ctx, t)
}

func TestLastTurnsAreForTheAnswer(t *testing.T) {
	var heard []string
	p := spy{script(t, []llm.ToolCall{changes, changes, changes, changes, changes, changes, right}), &heard}
	r := investigate(t, p, Config{MaxTurns: 8, NoSkeptic: true})
	if len(r.Evidence) != 5 || r.Diagnosis.Outcome != Found {
		t.Errorf("%d results, %+v; want the sixth call not run and the answer accepted", len(r.Evidence), r.Diagnosis)
	}
	marker := heard[0][strings.Index(heard[0], "[notice "):]
	marker = marker[:strings.Index(marker, "]")+1]
	last := strings.Join(heard[len(heard)-2:], " ")
	if !strings.Contains(last, marker+" Not run") || !strings.Contains(last, marker+" 2 turns left") {
		t.Errorf("notices lack the marker %s: %s", marker, last)
	}
}

type noChat struct{ llm.Provider }

func (noChat) Chat(string, []llm.ToolSpec) llm.Chat { return failed{llm.ErrLimit} }

func TestStrictFailsWithTheSkeptic(t *testing.T) {
	for _, strict := range []bool{false, true} {
		p := script(t, []llm.ToolCall{changes, right})
		_, err := Investigate(context.Background(), p, noChat{p}, source(t), "", Config{Strict: strict})
		if errors.Is(err, llm.ErrLimit) != strict {
			t.Errorf("strict %v: %v", strict, err)
		}
	}
}

func TestRefutationStandsWhenTheSecondCheckFails(t *testing.T) {
	r := investigate(t, script(t,
		[]llm.ToolCall{oom, blame(fixture.Decoy, "E1", oomQuote), blame(fixture.Decoy, "E1", oomQuote)},
		[]llm.ToolCall{rule(fixture.Decoy, Refuted, Citation{"E1", oomQuote})}, // and no replies for a second skeptic
	), Config{})
	if d := r.Diagnosis; d.Outcome != Insufficient || len(d.Causes) != 0 || len(d.Rejected) != 1 || len(r.Notes) != 1 {
		t.Errorf("notes=%v diagnosis=%+v", r.Notes, d)
	}
	// A new cause was never refuted, so it is kept, with low confidence.
	r = investigate(t, script(t,
		[]llm.ToolCall{oom, blame(fixture.Decoy, "E1", oomQuote), changes, blame(fixture.Cause, "E2", "data.DB_POOL_SIZE: 50 -> 2")},
		[]llm.ToolCall{rule(fixture.Decoy, Refuted, Citation{"E1", oomQuote})},
	), Config{})
	if c := r.Diagnosis.Causes; len(c) != 1 || c[0].Entity != fixture.Cause || c[0].Confidence != "low" {
		t.Errorf("causes = %+v", c)
	}
}

type noAlerts struct{}

func (noAlerts) Alerts(context.Context, telemetry.Window) ([]telemetry.Alert, error) {
	return nil, errors.New("prometheus: connection refused")
}

func TestReportNamesSourcesThatWereDown(t *testing.T) {
	src := source(t)
	src.Alerts = noAlerts{}
	var first Step
	p := script(t, []llm.ToolCall{changes, right}, []llm.ToolCall{rule(fixture.Cause, Upheld)})
	r, err := Investigate(context.Background(), p, p, src, "", Config{Progress: func(s Step) {
		if first.Action == "" {
			first = s
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Diagnosis.Causes; len(c) != 1 || c[0].Confidence != "high" || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "alerts (prometheus: connection refused)") {
		t.Errorf("notes=%v causes=%+v", r.Notes, c)
	}
	if !strings.Contains(first.Result, "connection refused") {
		t.Errorf("the first step was %+v, want the outage", first)
	}
}
