package bench

import (
	"math"
	"testing"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

const truth = `
spec:
  groups:
    - {id: cfg, kind: ConfigMap, namespace: shop, filter: ["cart-config"], root_cause: true}
    - {id: pol, kind: NetworkPolicy, namespace: shop, filter: ["deny"], root_cause: true}
    - {id: cart-pod, kind: Pod, namespace: shop, filter: ["cart-.*"]}
    - {id: cart-svc, kind: Service, namespace: shop, filter: ["cart\\b"]}
    - {id: gen-pod, kind: Pod, namespace: shop, filter: ["gen-.*"]}
  aliases:
    - [cart-pod, cart-svc]
`

func TestScore(t *testing.T) {
	tr, err := ParseTruth([]byte(truth))
	if err != nil {
		t.Fatal(err)
	}
	cfg, pol := "shop/ConfigMap/cart-config", "shop/NetworkPolicy/deny-all"
	for _, c := range []struct {
		name  string
		named []string
		want  float64
		wrong int
	}{
		{"nothing", nil, 0, 0},
		{"one of two causes", []string{cfg}, 0, 0},
		{"both", []string{cfg, pol}, 1, 0},
		{"both and an alias pair of symptoms", []string{cfg, pol, "shop/Pod/cart-1", "shop/Service/cart"}, 2.0 / 3, 1},
		{"both and an unknown entity", []string{cfg, pol, "shop/Pod/db-1"}, 2.0 / 3, 1},
		{"wrong namespace", []string{"other/ConfigMap/cart-config", pol}, 0, 1},
		{"a Deployment stands for its pods", []string{cfg, pol, "shop/Deployment/cart", "shop/Pod/cart-1"}, 2.0 / 3, 1},
	} {
		var es []telemetry.Entity
		for _, n := range c.named {
			e, err := telemetry.ParseEntity(n)
			if err != nil {
				t.Fatal(err)
			}
			es = append(es, e)
		}
		if s := tr.Score(es); math.Abs(s.Value-c.want) > 1e-9 || len(s.False) != c.wrong || s.NoAnswer != (len(es) == 0) {
			t.Errorf("%s: %+v, want %v with %d false", c.name, s, c.want, c.wrong)
		}
	}
}

func TestParseTruthNeedsARootCause(t *testing.T) {
	if _, err := ParseTruth([]byte("groups: [{id: a, kind: Pod, filter: [x]}]")); err == nil {
		t.Error("a truth without a root cause was accepted")
	}
}

func TestScheduleStandsForItsExperiments(t *testing.T) {
	tr, err := ParseTruth([]byte(`groups: [{id: j, kind: JVMChaos, namespace: chaos, filter: [ad-jvm], root_cause: true}, {id: p, kind: Pod, namespace: chaos, filter: ["db-.*"]}]`))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]float64{
		"chaos/Schedule/ad-jvm":       1,
		"chaos/JVMChaos/ad-jvm-x1":    1,
		"chaos/Schedule/cart-abort":   0, // another experiment
		"other/Schedule/ad-jvm":       0,
		"chaos/Schedule/db-1":         0,
		"chaos/Deployment/ad-jvm":     0,
		"chaos/NetworkChaos/ad-jvm-1": 0, // another kind of experiment
	} {
		e, err := telemetry.ParseEntity(name)
		if err != nil {
			t.Fatal(err)
		}
		if s := tr.Score([]telemetry.Entity{e}); s.Value != want {
			t.Errorf("%s: %+v, want %v", name, s, want)
		}
	}
}

func TestVisible(t *testing.T) {
	tr, err := ParseTruth([]byte(`groups: [{id: n, kind: Namespace, name: shop, namespace: shop, root_cause: true}, {id: c, kind: HTTPChaos, filter: [abort], root_cause: true}]`))
	if err != nil {
		t.Fatal(err)
	}
	ns, chaos := telemetry.Entity{Namespace: "shop", Kind: "Namespace", Name: "shop"}, telemetry.Entity{Namespace: "x", Kind: "HttpChaos", Name: "cart-abort"}
	if tr.Visible([]telemetry.Entity{ns}) || !tr.Visible([]telemetry.Entity{ns, chaos}) {
		t.Error("want visible only when both causes were recorded")
	}
	if s := tr.Score([]telemetry.Entity{ns, chaos}); s.Value != 1 {
		t.Errorf("a group with a name and no filter: %+v", s)
	}
}

func TestPodPatternOnADeployment(t *testing.T) {
	tr, err := ParseTruth([]byte(`groups: [{id: d, kind: Deployment, namespace: shop, filter: ["cart-.*"], root_cause: true}, {id: h, kind: HorizontalPodAutoscaler, namespace: shop, filter: ["*.*"], root_cause: true}]`))
	if err != nil {
		t.Fatal(err)
	}
	hpa := telemetry.Entity{Namespace: "shop", Kind: "HorizontalPodAutoscaler", Name: "cart"}
	for name, want := range map[string]float64{"cart": 1, "db": 0} {
		if s := tr.Score([]telemetry.Entity{hpa, {Namespace: "shop", Kind: "Deployment", Name: name}}); s.Value != want {
			t.Errorf("%s: %+v, want %v", name, s, want)
		}
	}
}

func TestShellPatterns(t *testing.T) {
	tr, err := ParseTruth([]byte(`groups: [{id: a, kind: Pod, namespace: shop, filter: ["*"], root_cause: true}, {id: b, kind: Service, filter: ["*-db"], root_cause: true}]`))
	if err != nil {
		t.Fatal(err)
	}
	pod, svc := telemetry.Entity{Namespace: "shop", Kind: "Pod", Name: "x"}, telemetry.Entity{Namespace: "shop", Kind: "Service", Name: "cart-db"}
	if s := tr.Score([]telemetry.Entity{pod, svc}); s.Value != 1 {
		t.Errorf("%+v", s)
	}
	svc.Name = "db-cart"
	if s := tr.Score([]telemetry.Entity{pod, svc}); s.Value != 0 {
		t.Errorf("another name matched: %+v", s)
	}
}
