package tools

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

const (
	revisionKey = "deployment.kubernetes.io/revision"
	historyKey  = "deployment.kubernetes.io/revision-history"
)

// replicaSet is one pod template that a Deployment has run.
type replicaSet struct {
	o         telemetry.Object
	created   time.Time
	marked    time.Time // when its current revision was written, or zero
	revisions []int     // ascending; several if the Deployment came back to it
}

// rollouts compares the pod templates that Deployments have run. Kubernetes
// keeps old ReplicaSets for rollbacks, so this gives the values before an edit
// even on a live cluster. want chooses by Deployment and ReplicaSet.
func rollouts(objs []telemetry.Object, want func(deployment, set telemetry.Entity) bool) ([]change, error) {
	type deployment struct {
		name string
		uid  string // a Deployment that was made anew starts again at revision 1
	}
	sets := map[deployment][]*replicaSet{}
	var order []deployment
	for _, o := range latest(objs) {
		var m struct {
			Metadata struct {
				CreationTimestamp time.Time
				Annotations       map[string]string
				OwnerReferences   []struct{ Kind, Name, UID string }
				ManagedFields     []struct {
					Time     time.Time
					FieldsV1 manifest
				}
			}
		}
		if err := json.Unmarshal(o.Body, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", o.Entity, err)
		}
		meta := m.Metadata
		rev, err := strconv.Atoi(meta.Annotations[revisionKey])
		if err != nil {
			continue
		}
		rs := &replicaSet{o: o, created: meta.CreationTimestamp, revisions: []int{rev}}
		for _, h := range strings.Split(meta.Annotations[historyKey], ",") {
			if n, err := strconv.Atoi(h); err == nil {
				rs.revisions = append(rs.revisions, n)
			}
		}
		slices.Sort(rs.revisions)
		rs.revisions = slices.Compact(rs.revisions)
		for _, f := range meta.ManagedFields {
			if dig(f.FieldsV1, "f:metadata", "f:annotations", "f:"+revisionKey) != nil {
				rs.marked = f.Time
			}
		}
		for _, r := range meta.OwnerReferences {
			d := telemetry.Entity{Namespace: o.Entity.Namespace, Kind: r.Kind, Name: r.Name}
			if r.Kind != "Deployment" || !want(d, o.Entity) {
				continue
			}
			k := deployment{d.String(), r.UID}
			if sets[k] == nil {
				order = append(order, k)
			}
			sets[k] = append(sets[k], rs)
		}
	}
	var out []change
	for _, k := range order {
		cs, err := compareSets(k.name, sets[k])
		if err != nil {
			return nil, err
		}
		out = append(out, cs...)
	}
	return out, nil
}

func compareSets(name string, sets []*replicaSet) ([]change, error) {
	by := map[int]*replicaSet{}
	var revs []int
	for _, rs := range sets {
		for _, r := range rs.revisions {
			by[r] = rs
			revs = append(revs, r)
		}
	}
	slices.Sort(revs)
	revs = slices.Compact(revs)
	var out []change
	for i := 1; i < len(revs); i++ {
		rev, was := revs[i], revs[i-1]
		rs, old := by[rev], by[was]
		if rs == old {
			continue
		}
		d, err := templateDiff(old.o, rs.o)
		if err != nil {
			return nil, err
		}
		if len(d) == 0 {
			continue
		}
		c := change{of: name, at: rs.created, text: fmt.Sprintf("ROLLOUT %s revision %d -> %d, pods now from %s", name, was, rev, rs.o.Entity)}
		if rev != rs.revisions[0] {
			c.after, c.at = returned(rs, rev, sets)
			c.text += fmt.Sprintf(", going back to the template of revision %d", rs.revisions[0])
		}
		if was != rev-1 {
			c.text += " (the revisions between them are not kept)"
		}
		c.text += "\n    " + strings.Join(d, "\n    ")
		out = append(out, c)
	}
	return out, nil
}

// returned bounds when a Deployment came back to an old ReplicaSet, whose
// creation time says nothing about that.
func returned(rs *replicaSet, rev int, sets []*replicaSet) (after, at time.Time) {
	at = rs.o.Seen
	if rev == rs.revisions[len(rs.revisions)-1] && !rs.marked.IsZero() {
		at = rs.marked
	}
	for _, x := range sets {
		if x.revisions[0] < rev && x.created.After(after) {
			after = x.created
		}
		if x.revisions[0] > rev && x.created.Before(at) {
			at = x.created
		}
	}
	return after, at
}

func templateDiff(a, z telemetry.Object) ([]string, error) {
	old, oldRaw, err := template(a)
	if err != nil {
		return nil, err
	}
	now, nowRaw, err := template(z)
	if err != nil {
		return nil, err
	}
	return fieldDiff(old, oldRaw, now, nowRaw), nil
}

// template flattens the pod template, with and without masking.
func template(o telemetry.Object) (masked, raw map[string]string, err error) {
	flat := func(read func(telemetry.Object) (manifest, error)) (map[string]string, error) {
		m, err := read(o) // all of it, because the masking depends on the context
		if err != nil {
			return nil, err
		}
		if l, ok := dig(m, "spec", "template", "metadata", "labels").(manifest); ok {
			delete(l, "pod-template-hash") // differs by design
		}
		out := map[string]string{}
		flatten("spec.template", dig(m, "spec", "template"), out)
		return out, nil
	}
	if masked, err = flat(parse); err != nil {
		return nil, nil, err
	}
	raw, err = flat(unmask)
	return masked, raw, err
}

// newRollouts leaves out a rollout if the recording caught the same edit of the
// Deployment. Two rollouts between observations both stay, because the edit
// shows only their sum.
func newRollouts(rolls, seen []change) []change {
	within := func(r, e change) bool {
		return e.of == r.of && !e.after.IsZero() && strings.Contains(e.text, "\n    spec.template.") && !r.at.Before(e.after) && !r.at.After(e.at)
	}
	var out []change
	for _, r := range rolls {
		known := false
		for _, e := range seen {
			if !within(r, e) {
				continue
			}
			n := 0
			for _, x := range rolls {
				if within(x, e) {
					n++
				}
			}
			known = known || n == 1
		}
		if !known {
			out = append(out, r)
		}
	}
	return out
}
