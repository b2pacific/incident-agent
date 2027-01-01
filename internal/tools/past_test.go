package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func TestPastIncidentsAreLeadsAndNotProof(t *testing.T) {
	src := telemetry.Sources{Window: telemetry.Window{Start: midnight, End: midnight}, Logs: fake{}, Past: []telemetry.PastIncident{
		{Title: "CartErrors", Began: midnight, Answer: "shop/ConfigMap/cart-config (high confidence)", Verdict: telemetry.Right, Note: "pool was cut,\nput it back", SameAlert: true},
		{Title: "CartErrors", Began: midnight, Answer: "shop/Deployment/victim", Verdict: telemetry.Wrong, SameAlert: true},
		{Title: "CartErrors", Began: midnight, Answer: "shop/Deployment/guess", Summary: "a guess", SameAlert: true},
		{Title: "AdsSlow", Began: midnight, Answer: "shop/Deployment/ads", Verdict: telemetry.Right},
		{Title: "Unrelated", Began: midnight, Answer: "shop/Deployment/other"},
	}}
	l := &Ledger{}
	b, err := New(context.Background(), src, l)
	if err != nil {
		t.Fatal(err)
	}
	got := use(t, b, pastTool, `{}`)
	for _, want := range []string{"The same alert: 3", "CONFIRMED this answer: shop/ConfigMap/cart-config", "note: pool was cut, put it back", "WRONG: shop/Deployment/victim", "Nobody checked the answer", "AdsSlow"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	for _, bad := range []string{"guess", "Unrelated"} {
		if strings.Contains(got, bad) {
			t.Errorf("an unchecked answer is shown: %q in\n%s", bad, got)
		}
	}
	if got := use(t, b, pastTool, `{"contains":"ADS"}`); !strings.Contains(got, "AdsSlow") || strings.Contains(got, "CartErrors") {
		t.Errorf("filter: %s", got)
	}
	if err := l.CheckQuote("E1", "shop/ConfigMap/cart-config (high confidence)"); err == nil || !strings.Contains(err.Error(), "proves nothing about this one") {
		t.Errorf("an earlier incident was accepted as proof: %v", err)
	}
	if ok, _ := b.HasEntity(context.Background(), telemetry.Entity{Namespace: "shop", Kind: "ConfigMap", Name: "cart-config"}); ok {
		t.Error("an entity counts as seen because of an earlier incident")
	}
	src.Past = nil
	if b, err = New(context.Background(), src, l); err != nil {
		t.Fatal(err)
	}
	for _, x := range b.Tools() {
		if x.Name == pastTool {
			t.Error("the tool is offered without anything to show")
		}
	}
}
