package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Kubernetes reads objects and events. It never asks for Secrets, so the
// agent's role does not need access to them.
type Kubernetes struct {
	dyn        dynamic.Interface
	disc       discovery.DiscoveryInterface
	namespaces []string // empty means all

	mu    sync.Mutex
	at    time.Time
	cache []telemetry.Object
}

// cacheFor limits how often an investigation lists the cluster again.
const cacheFor = time.Minute

// OpenKubernetes uses a kubeconfig, or the pod's service account when both
// arguments are empty and it runs in a cluster.
func OpenKubernetes(kubeconfig, kubeContext string, namespaces []string) (*Kubernetes, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: kubeContext}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	cfg.QPS, cfg.Burst = 20, 40
	cfg.Timeout = 30 * time.Second
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	return &Kubernetes{dyn: dyn, disc: disc, namespaces: namespaces}, nil
}

// skip lists resources that hold credentials or are only bookkeeping.
var skip = map[string]bool{
	"secrets": true, "events": true, "leases": true, "endpointslices": true, "endpoints": true, "controllerrevisions": true,
	"componentstatuses": true, "apiservices": true, "customresourcedefinitions": true, "flowschemas": true, "prioritylevelconfigurations": true,
	"csinodes": true, "csidrivers": true, "clusterroles": true, "clusterrolebindings": true, "tokenreviews": true, "certificatesigningrequests": true,
}

// Objects implements telemetry.ObjectSource with the current state. A cluster
// keeps no history, so the window does not filter.
func (k *Kubernetes) Objects(ctx context.Context, q telemetry.ObjectQuery) ([]telemetry.Object, error) {
	all, err := k.list(ctx)
	if err != nil {
		return nil, err
	}
	var out []telemetry.Object
	for _, o := range all {
		if q.Match(o.Entity) {
			out = append(out, o)
		}
	}
	return out, nil
}

func (k *Kubernetes) list(ctx context.Context) ([]telemetry.Object, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if time.Since(k.at) < cacheFor {
		return k.cache, nil
	}
	groups, err := k.disc.ServerPreferredResources()
	if err != nil && len(groups) == 0 { // one broken extension API must not hide the rest
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	now := time.Now().UTC()
	var out []telemetry.Object
	for _, g := range groups {
		gv, err := schema.ParseGroupVersion(g.GroupVersion)
		if err != nil {
			return nil, fmt.Errorf("kubernetes: %w", err)
		}
		if gv.Group == "metrics.k8s.io" {
			continue
		}
		for _, r := range g.APIResources {
			if skip[r.Name] || strings.Contains(r.Name, "/") || !has(r.Verbs, "list") {
				continue
			}
			items, err := k.listResource(ctx, gv.WithResource(r.Name), r.Namespaced)
			if err != nil {
				return nil, fmt.Errorf("kubernetes: list %s: %w", r.Name, err)
			}
			for _, it := range items {
				if it.GetKind() == "" {
					it.SetKind(r.Kind)
				}
				body, err := json.Marshal(it.Object)
				if err != nil {
					return nil, err
				}
				out = append(out, telemetry.Object{Entity: telemetry.Entity{Namespace: it.GetNamespace(), Kind: it.GetKind(), Name: it.GetName()}, Seen: now, Body: body})
			}
		}
	}
	k.cache, k.at = out, time.Now()
	return out, nil
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (k *Kubernetes) listResource(ctx context.Context, gvr schema.GroupVersionResource, namespaced bool) ([]unstructured.Unstructured, error) {
	scopes := []string{""}
	if namespaced && len(k.namespaces) > 0 {
		scopes = k.namespaces
	}
	var out []unstructured.Unstructured
	for _, ns := range scopes {
		opts := metav1.ListOptions{Limit: 500}
		for {
			l, err := k.dyn.Resource(gvr).Namespace(ns).List(ctx, opts)
			if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || apierrors.IsMethodNotSupported(err) {
				break // the role does not allow it, which is a valid choice
			}
			if err != nil {
				return nil, err
			}
			out = append(out, l.Items...)
			if opts.Continue = l.GetContinue(); opts.Continue == "" {
				break
			}
		}
	}
	return out, nil
}

// Events implements telemetry.EventSource. Clusters usually keep one hour.
func (k *Kubernetes) Events(ctx context.Context, q telemetry.EventQuery) ([]telemetry.Event, error) {
	items, err := k.listResource(ctx, schema.GroupVersionResource{Version: "v1", Resource: "events"}, true)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	var out []telemetry.Event
	var bad error
	for _, it := range items {
		var e struct {
			Type, Reason, Message    string
			Count                    int
			LastTimestamp, EventTime *time.Time
			Series                   *struct{ Count int }
			InvolvedObject           struct{ Kind, Namespace, Name string }
		}
		body, err := json.Marshal(it.Object)
		if err == nil {
			err = json.Unmarshal(body, &e)
		}
		if err != nil {
			bad = errors.Join(bad, err)
			continue
		}
		at := it.GetCreationTimestamp().Time
		for _, t := range []*time.Time{e.EventTime, e.LastTimestamp} {
			if t != nil && !t.IsZero() {
				at = *t
			}
		}
		n := max(1, e.Count)
		if e.Series != nil {
			n = max(n, e.Series.Count)
		}
		ev := telemetry.Event{Time: at.UTC(), Type: e.Type, Reason: e.Reason, Message: e.Message, Count: n,
			Object: telemetry.Entity{Namespace: e.InvolvedObject.Namespace, Kind: e.InvolvedObject.Kind, Name: e.InvolvedObject.Name}}
		if q.Match(ev) {
			out = append(out, ev)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, bad
}
