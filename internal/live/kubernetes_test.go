package live

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

type preferred struct{ *fakediscovery.FakeDiscovery }

func (p preferred) ServerPreferredResources() ([]*metav1.APIResourceList, error) {
	return p.Resources, nil
}

func TestKubernetesReadsObjectsAndEventsButNoSecrets(t *testing.T) {
	obj := func(kind, name string, extra map[string]any) runtime.Object {
		m := map[string]any{"apiVersion": "v1", "kind": kind, "metadata": map[string]any{"name": name, "namespace": "shop", "creationTimestamp": "2026-01-15T10:00:00Z"}}
		for k, v := range extra {
			m[k] = v
		}
		return &unstructured.Unstructured{Object: m}
	}
	gvr := func(r string) schema.GroupVersionResource {
		return schema.GroupVersionResource{Version: "v1", Resource: r}
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvr("configmaps"): "ConfigMapList", gvr("secrets"): "SecretList", gvr("events"): "EventList"},
		obj("ConfigMap", "cart-config", map[string]any{"data": map[string]any{"POOL": "2"}}), obj("Secret", "db", nil),
		obj("Event", "e1", map[string]any{"type": "Warning", "reason": "BackOff", "message": "m", "count": int64(4), "lastTimestamp": "2026-01-15T10:05:00Z",
			"involvedObject": map[string]any{"kind": "Pod", "namespace": "shop", "name": "cart-1"}}))
	list := metav1.Verbs{"get", "list"}
	disc := preferred{&fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{Resources: []*metav1.APIResourceList{{GroupVersion: "v1", APIResources: []metav1.APIResource{
		{Name: "configmaps", Kind: "ConfigMap", Namespaced: true, Verbs: list}, {Name: "secrets", Kind: "Secret", Namespaced: true, Verbs: list},
		{Name: "events", Kind: "Event", Namespaced: true, Verbs: list}, {Name: "pods/log", Kind: "Pod", Namespaced: true, Verbs: list},
	}}}}}}
	k := &Kubernetes{dyn: dyn, disc: disc, namespaces: []string{"shop"}}
	objs, err := k.Objects(context.Background(), telemetry.ObjectQuery{})
	if err != nil || len(objs) != 1 || objs[0].Entity.String() != "shop/ConfigMap/cart-config" || !strings.Contains(string(objs[0].Body), `"POOL":"2"`) {
		t.Errorf("objects = %+v, %v", objs, err)
	}
	evs, err := k.Events(context.Background(), telemetry.EventQuery{WarningsOnly: true})
	if err != nil || len(evs) != 1 || evs[0].Count != 4 || !evs[0].Time.Equal(time.Date(2026, 1, 15, 10, 5, 0, 0, time.UTC)) {
		t.Errorf("events = %+v, %v", evs, err)
	}
	for _, a := range dyn.Actions() {
		if a.GetVerb() != "list" || a.GetResource().Resource == "secrets" {
			t.Errorf("unexpected request: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}
