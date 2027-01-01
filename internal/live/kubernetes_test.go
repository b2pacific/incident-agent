package live

import (
	"context"
	"errors"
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

func TestKubernetesSurvivesABrokenResource(t *testing.T) {
	gvr := func(r string) schema.GroupVersionResource {
		return schema.GroupVersionResource{Version: "v1", Resource: r}
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{gvr("configmaps"): "ConfigMapList", gvr("widgets"): "WidgetList"},
		&unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "c", "namespace": "shop"}}})
	dyn.PrependReactor("list", "widgets", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("conversion webhook failed")
	})
	list := metav1.Verbs{"list"}
	res := []metav1.APIResource{{Name: "widgets", Kind: "Widget", Namespaced: true, Verbs: list}, {Name: "configmaps", Kind: "ConfigMap", Namespaced: true, Verbs: list}}
	open := func(r []metav1.APIResource) *Kubernetes {
		return &Kubernetes{dyn: dyn, disc: preferred{&fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{Resources: []*metav1.APIResourceList{{GroupVersion: "v1", APIResources: r}}}}}}
	}
	k := open(res)
	objs, err := k.Objects(context.Background(), telemetry.ObjectQuery{})
	if err != nil || len(objs) != 1 || len(k.Gaps()) != 1 || !strings.Contains(k.Gaps()[0], "widgets: conversion webhook failed") {
		t.Errorf("objects = %+v, gaps = %v, %v", objs, k.Gaps(), err)
	}
	if _, err := open(res[:1]).Objects(context.Background(), telemetry.ObjectQuery{}); err == nil {
		t.Error("nothing could be read, but there was no error")
	}
}

func TestKubernetesEventTimes(t *testing.T) {
	event := func(name string, extra map[string]any) runtime.Object {
		m := map[string]any{"apiVersion": "v1", "kind": "Event", "metadata": map[string]any{"name": name, "namespace": "shop", "creationTimestamp": "2026-01-15T09:00:00Z"}, "reason": name}
		for k, v := range extra {
			m[k] = v
		}
		return &unstructured.Unstructured{Object: m}
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{{Version: "v1", Resource: "events"}: "EventList"},
		event("series", map[string]any{"eventTime": "2026-01-15T09:00:00.000000Z", "series": map[string]any{"count": int64(90), "lastObservedTime": "2026-01-15T10:10:00.000000Z"}}),
		event("counted", map[string]any{"count": int64(50), "firstTimestamp": "2026-01-15T09:00:00Z", "lastTimestamp": "2026-01-15T10:45:00Z"}),
		event("over", map[string]any{"firstTimestamp": "2026-01-15T09:00:00Z", "lastTimestamp": "2026-01-15T09:30:00Z"}))
	evs, err := (&Kubernetes{dyn: dyn}).Events(context.Background(), telemetry.EventQuery{Window: win}) // 10:00 to 10:30
	if err != nil || len(evs) != 2 || evs[0].Reason != "series" || evs[0].Count != 90 || evs[1].Reason != "counted" {
		t.Fatalf("events = %+v, %v; want the two that were going on in the period", evs, err)
	}
	if nine := t0.Add(-time.Hour); !evs[0].First.Equal(nine) || !evs[1].First.Equal(nine) || !evs[0].Time.Equal(t0.Add(10*time.Minute)) {
		t.Errorf("times = %+v", evs)
	}
}
