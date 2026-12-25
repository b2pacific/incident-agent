package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/tools"
)

func TestReportsShowTheAnswerAndEscapeEvidence(t *testing.T) {
	r := &agent.Result{Incident: "checkout down", Model: "m", CostKnown: true, CostUSD: 0.5,
		Evidence: []tools.Evidence{{ID: "E1", Tool: "search_logs", Input: []byte(`{}`), Output: "<script>alert(1)</script>"}},
		Diagnosis: agent.Diagnosis{Outcome: agent.Found, Summary: "The pool is too small.",
			Causes: []agent.Cause{{Entity: "shop/ConfigMap/cart-config", Confidence: "high",
				Claims:  []agent.Claim{{Statement: "It was cut.", Citations: []agent.Citation{{Evidence: "E1", Quote: "50 -> 2"}}}},
				Verdict: &agent.Verdict{Ruling: agent.Upheld, Reason: "It fits."}}}}}
	var b bytes.Buffer
	if err := HTML(&b, r); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"html": b.String(), "markdown": Markdown(r)} {
		for _, want := range []string{"shop/ConfigMap/cart-config", "The pool is too small.", "It was cut.", "upheld", "$0.500"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	if strings.Contains(b.String(), "<script>alert") {
		t.Error("evidence is not escaped")
	}
	b.Reset()
	if err := Index(&b, []Row{{ID: "x", Title: "<b>", State: "done"}}); err != nil || strings.Contains(b.String(), "<b>") {
		t.Errorf("index: %v %s", err, b.String())
	}
}
