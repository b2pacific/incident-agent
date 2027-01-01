package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/redact"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

type manifest = map[string]any

// dig follows a path of map keys.
func dig(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(manifest)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func text(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func list(v any) []any { l, _ := v.([]any); return l }

// withGaps says which kinds could not be read, so that a tool does not seem to
// have looked at them.
func (b *Toolbox) withGaps(run func(context.Context, json.RawMessage) (string, error)) func(context.Context, json.RawMessage) (string, error) {
	return func(ctx context.Context, in json.RawMessage) (string, error) {
		out, err := run(ctx, in)
		if g, ok := b.src.Objects.(telemetry.GapSource); ok && err == nil {
			if gaps := g.Gaps(); len(gaps) > 0 {
				out = "These could not be read and are missing below: " + oneLine(strings.Join(gaps, "; "), 600) + "\n" + out
			}
		}
		return out, err
	}
}

func parse(o telemetry.Object) (manifest, error) {
	m, err := unmask(o)
	if err != nil {
		return nil, err
	}
	redact.Manifest(m)
	return m, nil
}

// unmask is parse without the masking. Its result must not reach a model.
func unmask(o telemetry.Object) (manifest, error) {
	var m manifest
	if err := json.Unmarshal(o.Body, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", o.Entity, err)
	}
	if m["kind"] == nil {
		m["kind"] = o.Entity.Kind
	}
	if meta, ok := m["metadata"].(manifest); ok {
		for _, k := range []string{"managedFields", "resourceVersion", "uid", "generation", "selfLink"} {
			delete(meta, k)
		}
	}
	return m, nil
}

// latest keeps the newest version of each object, in a stable order.
func latest(objs []telemetry.Object) []telemetry.Object {
	m := map[string]telemetry.Object{}
	for _, o := range objs {
		m[o.Entity.String()] = o
	}
	out := make([]telemetry.Object, 0, len(m))
	for _, k := range sortedKeys(m) {
		out = append(out, m[k])
	}
	return out
}

func (b *Toolbox) listObjects(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct{ Namespace, Kind, Name string }](raw)
	if err != nil {
		return "", err
	}
	objs, err := b.src.Objects.Objects(ctx, telemetry.ObjectQuery{Namespace: in.Namespace, Kind: in.Kind, Name: in.Name})
	err = b.saw("objects", err)
	if err != nil {
		return "", err
	}
	now := latest(objs)
	if len(now) == 0 {
		return "No objects match.\n", nil
	}
	var s strings.Builder
	if in.Kind == "" && in.Name == "" {
		counts := map[string]int{}
		for _, o := range now {
			ns := o.Entity.Namespace
			if ns == "" {
				ns = telemetry.ClusterScope
			}
			counts[ns+"/"+o.Entity.Kind]++
		}
		s.WriteString("Objects by namespace and kind. Give a kind or a name for details.\n")
		for _, k := range sortedKeys(counts) {
			fmt.Fprintf(&s, "%s: %d\n", k, counts[k])
		}
		return s.String(), nil
	}
	for _, o := range now {
		m, err := parse(o)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&s, "%s created %s last seen %s %s\n", o.Entity, orDash(text(dig(m, "metadata", "creationTimestamp"))), clock(o.Seen), status(m))
	}
	return s.String(), nil
}

// status summarises the health of an object in one line.
func status(m manifest) string {
	var p []string
	add := func(k string, v any) {
		if t := text(v); t != "" {
			p = append(p, k+"="+t)
		}
	}
	switch text(m["kind"]) {
	case "Deployment", "StatefulSet", "ReplicaSet":
		add("replicas", dig(m, "spec", "replicas"))
		add("ready", orZero(dig(m, "status", "readyReplicas")))
		add("updated", dig(m, "status", "updatedReplicas"))
	case "DaemonSet":
		add("desired", dig(m, "status", "desiredNumberScheduled"))
		add("ready", dig(m, "status", "numberReady"))
	case "Pod":
		add("phase", dig(m, "status", "phase"))
		add("node", dig(m, "spec", "nodeName"))
		for _, c := range list(dig(m, "status", "containerStatuses")) {
			d := text(dig(c, "name")) + " ready=" + text(dig(c, "ready")) + " restarts=" + text(dig(c, "restartCount"))
			if r := text(dig(c, "state", "waiting", "reason")); r != "" {
				d += " waiting:" + r
			}
			if r := text(dig(c, "lastState", "terminated", "reason")); r != "" {
				d += " last-terminated:" + r + " exit=" + text(dig(c, "lastState", "terminated", "exitCode"))
			}
			p = append(p, "["+d+"]")
		}
	case "ResourceQuota":
		add("hard", dig(m, "status", "hard"))
		add("used", dig(m, "status", "used"))
	case "HorizontalPodAutoscaler":
		add("min", dig(m, "spec", "minReplicas"))
		add("max", dig(m, "spec", "maxReplicas"))
		add("current", dig(m, "status", "currentReplicas"))
	case "Service":
		add("selector", dig(m, "spec", "selector"))
		add("ports", dig(m, "spec", "ports"))
	case "Node":
		for _, c := range list(dig(m, "status", "conditions")) {
			add(text(dig(c, "type")), dig(c, "status"))
		}
	}
	return oneLine(strings.Join(p, " "), 500)
}

func orZero(v any) any {
	if v == nil {
		return "0"
	}
	return v
}

func (b *Toolbox) exact(ctx context.Context, entity string) ([]telemetry.Object, telemetry.Entity, error) {
	e, err := telemetry.ParseEntity(entity)
	if err != nil {
		return nil, e, err
	}
	objs, err := b.src.Objects.Objects(ctx, telemetry.ObjectQuery{Namespace: e.Namespace, Kind: e.Kind, Name: e.Name, Exact: true})
	err = b.saw("objects", err)
	if err != nil {
		return nil, e, err
	}
	if len(objs) == 0 {
		return nil, e, fmt.Errorf("%s was not found; use list_objects to find the exact name", e)
	}
	return objs, e, nil
}

func (b *Toolbox) getObject(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct{ Entity string }](raw)
	if err != nil {
		return "", err
	}
	objs, _, err := b.exact(ctx, in.Entity)
	if err != nil {
		return "", err
	}
	o := objs[len(objs)-1]
	m, err := parse(o)
	if err != nil {
		return "", err
	}
	flat := map[string]string{}
	flatten("", m, flat)
	var s strings.Builder
	fmt.Fprintf(&s, "%s as seen at %s\n", o.Entity, clock(o.Seen))
	for _, k := range sortedKeys(flat) {
		fmt.Fprintf(&s, "%s: %s\n", k, clip(flat[k], 4000))
	}
	return s.String(), nil
}

// flatten turns a manifest into path and value pairs. List items that have a
// name use it in the path, so that reordering is not a change.
func flatten(prefix string, v any, out map[string]string) {
	switch x := v.(type) {
	case manifest:
		if len(x) == 0 {
			out[prefix] = "{}"
		}
		for k, c := range x {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			flatten(p, c, out)
		}
	case []any:
		if len(x) == 0 {
			out[prefix] = "[]"
		}
		for i, c := range x {
			id := fmt.Sprint(i)
			for _, k := range []string{"name", "type", "containerPort"} {
				if n := text(dig(c, k)); n != "" {
					id = n
					break
				}
			}
			p := prefix + "[" + id + "]"
			if _, dup := out[p+".name"]; dup {
				p = fmt.Sprintf("%s[%s#%d]", prefix, id, i)
			}
			flatten(p, c, out)
		}
	default:
		out[prefix] = text(v)
	}
}

// churn lists kinds that change constantly as a side effect of others.
var churn = map[string]bool{"Lease": true, "Event": true, "EndpointSlice": true, "Endpoints": true, "ControllerRevision": true}

type change struct {
	at      time.Time
	after   time.Time // for an edit seen only later: it happened between after and at
	text    string
	of      string // the object, for an edit or a rollout
	created string // set for a plain creation, which can be grouped
}

func (b *Toolbox) objectChanges(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct {
		span
		Namespace     string `json:"namespace"`
		Kind          string `json:"kind"`
		Name          string `json:"name"`
		IncludeStatus bool   `json:"include_status"`
	}](raw)
	if err != nil {
		return "", err
	}
	w, err := b.window(in.span)
	if err != nil {
		return "", err
	}
	objs, err := b.src.Objects.Objects(ctx, telemetry.ObjectQuery{Namespace: in.Namespace, Kind: in.Kind, Name: in.Name})
	err = b.saw("objects", err)
	if err != nil {
		return "", err
	}
	versions := map[string][]telemetry.Object{}
	var end time.Time
	for _, o := range objs {
		if in.Kind == "" && churn[o.Entity.Kind] {
			continue
		}
		versions[o.Entity.String()] = append(versions[o.Entity.String()], o)
		if o.Seen.After(end) {
			end = o.Seen
		}
	}
	var all, changes []change
	earlier, later := 0, 0
	for _, k := range sortedKeys(versions) {
		cs, err := diffVersions(k, versions[k], in.IncludeStatus)
		if err != nil {
			return "", err
		}
		writes, err := lastWrites(k, versions[k])
		if err != nil {
			return "", err
		}
		all = append(append(all, cs...), writes...)
	}
	if in.Kind == "" || strings.EqualFold(in.Kind, "Deployment") || strings.EqualFold(in.Kind, "ReplicaSet") {
		// Asked for separately, because the filters can leave out the ReplicaSets.
		sets, err := b.src.Objects.Objects(ctx, telemetry.ObjectQuery{Namespace: in.Namespace, Kind: "ReplicaSet"})
		if err = b.saw("objects", err); err != nil {
			return "", err
		}
		named := telemetry.ObjectQuery{Name: in.Name}
		rolls, err := rollouts(sets, func(d, rs telemetry.Entity) bool { return named.Match(d) || named.Match(rs) })
		if err != nil {
			return "", err
		}
		all = append(all, newRollouts(rolls, all)...)
	}
	for _, c := range all {
		if w.Contains(c.at) || !c.after.IsZero() && c.after.Before(w.End) && c.at.After(w.Start) {
			changes = append(changes, c)
		} else if c.at.Before(w.Start) {
			earlier++
		} else {
			later++
		}
	}
	hint := ""
	if earlier+later > 0 {
		hint = fmt.Sprintf("%d earlier and %d later changes are outside this period. Leave out start and end to see them.\n", earlier, later)
	}
	if len(changes) == 0 {
		return "No creations, deletions or edits in this period.\n" + hint, nil
	}
	changes = groupInstalls(changes)
	// Nearest to the onset first: that is where a cause is likely, and it
	// survives clipping.
	near := func(c change) time.Duration { return b.onset.Sub(c.at).Abs() }
	sort.SliceStable(changes, func(i, j int) bool { return near(changes[i]) < near(changes[j]) })
	var s strings.Builder
	fmt.Fprintf(&s, "%d changes. Closest to %s first. The recording is checked now and then, so an edit can have happened at any time in the interval shown.\n"+hint, len(changes), clock(b.onset))
	for _, c := range changes {
		if !c.after.IsZero() {
			s.WriteString("between " + clock(c.after) + " and ")
		}
		s.WriteString(clock(c.at) + " " + c.text + "\n")
	}
	return s.String(), nil
}

// groupInstalls folds many plain creations within a minute into one line.
// Installing a chart creates dozens of objects and would bury a real change.
func groupInstalls(in []change) []change {
	const many = 8
	byMinute := map[int64][]change{}
	for _, c := range in {
		if c.created != "" {
			m := c.at.Unix() / 60
			byMinute[m] = append(byMinute[m], c)
		}
	}
	var out []change
	for _, c := range in {
		if c.created == "" || len(byMinute[c.at.Unix()/60]) < many {
			out = append(out, c)
		}
	}
	for _, cs := range byMinute {
		if len(cs) < many {
			continue
		}
		names := make([]string, len(cs))
		for i, c := range cs {
			names[i] = c.created
		}
		sort.Strings(names)
		out = append(out, change{at: cs[0].at, text: fmt.Sprintf("CREATED %d objects within a minute: %s", len(cs), clip(strings.Join(names, " "), 900))})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].text < out[j].text })
	return out
}

func diffVersions(name string, vs []telemetry.Object, withStatus bool) ([]change, error) {
	var out []change
	var prev, prevRaw map[string]string
	deleting := false
	for i, o := range vs {
		if i > 0 && string(vs[i-1].Body) == string(o.Body) {
			continue
		}
		raw, err := unmask(o)
		if err != nil {
			return nil, err
		}
		m, err := parse(o)
		if err != nil {
			return nil, err
		}
		if prev == nil {
			if t, err := time.Parse(time.RFC3339, text(dig(m, "metadata", "creationTimestamp"))); err == nil {
				c := change{at: t, text: "CREATED " + name}
				if spec := brief(m); spec != "" {
					c.text += " " + spec
				} else {
					c.created = name
				}
				out = append(out, c)
			}
		}
		if t, err := time.Parse(time.RFC3339, text(dig(m, "metadata", "deletionTimestamp"))); err == nil && !deleting {
			deleting = true
			out = append(out, change{at: t, text: "DELETED " + name})
		}
		if !withStatus {
			delete(m, "status")
			delete(raw, "status")
		}
		cur, curRaw := map[string]string{}, map[string]string{}
		flatten("", m, cur)
		flatten("", raw, curRaw)
		if prev != nil {
			d := fieldDiff(prev, prevRaw, cur, curRaw)
			if len(d) > 0 {
				out = append(out, change{of: name, at: o.Seen, after: vs[i-1].Seen, text: "EDITED " + name + "\n    " + strings.Join(d, "\n    ")})
			}
		}
		prev, prevRaw = cur, curRaw
	}
	return out, nil
}

// fieldDiff compares the raw values and shows the masked ones.
func fieldDiff(prev, prevRaw, cur, curRaw map[string]string) []string {
	var d []string
	for _, k := range union(prev, cur) {
		if prevRaw[k] == curRaw[k] || cur[k] == redact.Omitted || strings.HasSuffix(k, revisionKey) || strings.HasPrefix(k, "metadata.deletion") {
			continue
		}
		if prev[k] == cur[k] { // a new password can be the cause
			d = append(d, k+" (the value changed, but is masked)") // without a colon, which would mask this note too
			continue
		}
		a, z := around(prev[k], cur[k])
		d = append(d, fmt.Sprintf("%s: %s -> %s", k, orNone(a), orNone(z)))
	}
	if len(d) > 25 {
		d = append(d[:25], fmt.Sprintf("and %d more fields", len(d)-25))
	}
	return d
}

// lastWrites reads who last wrote which fields from the object's own
// bookkeeping. It reveals edits made before the first observation, and is all
// there is on a live cluster, except for rollouts. Values before the edit are
// not recorded there.
func lastWrites(name string, vs []telemetry.Object) ([]change, error) {
	var m struct {
		Metadata struct {
			CreationTimestamp time.Time
			ManagedFields     []struct {
				Manager, Subresource string
				Time                 time.Time
				FieldsV1             manifest
			}
		}
	}
	if err := json.Unmarshal(vs[len(vs)-1].Body, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var out []change
	for _, f := range m.Metadata.ManagedFields {
		// The write that created the object is not an edit, and controllers
		// update status all the time.
		if f.Subresource == "status" || f.Time.Sub(m.Metadata.CreationTimestamp) < time.Minute || f.Manager == "kube-controller-manager" {
			continue
		}
		var paths []string
		fieldPaths("", f.FieldsV1, &paths)
		if len(paths) == 0 {
			continue
		}
		sort.Strings(paths)
		out = append(out, change{at: f.Time, text: fmt.Sprintf("WRITTEN %s by %s, fields: %s", name, f.Manager, oneLine(strings.Join(paths, " "), 500))})
	}
	return out, nil
}

func fieldPaths(prefix string, v manifest, out *[]string) {
	leaf := true
	for k, c := range v {
		name, isField := strings.CutPrefix(k, "f:")
		if !isField && !strings.HasPrefix(k, "k:") {
			continue
		}
		leaf = false
		p := name
		if prefix != "" {
			p = prefix + "." + name
		}
		if strings.HasPrefix(p, "metadata.annotations.deployment.kubernetes.io") || strings.HasPrefix(p, "status") {
			continue
		}
		m, _ := c.(manifest)
		fieldPaths(p, m, out)
	}
	if leaf && prefix != "" {
		*out = append(*out, prefix)
	}
}

// brief shows what a new object does, for kinds where that is the point.
func brief(m manifest) string {
	switch text(m["kind"]) {
	case "Pod", "ReplicaSet", "Job", "ServiceAccount", "Secret", "ConfigMap", "Service", "Deployment", "DaemonSet", "StatefulSet", "Node", "Namespace",
		"PersistentVolume", "PersistentVolumeClaim", "VolumeAttachment":
		return ""
	}
	if sp := m["spec"]; sp != nil {
		return "spec=" + oneLine(text(sp), 400)
	}
	return ""
}

// around trims a long common prefix and suffix, so that an edit deep inside a
// config file stays visible.
func around(a, z string) (string, string) {
	const keep, long = 60, 240
	if len(a) <= long && len(z) <= long {
		return a, z
	}
	i := 0
	for i < len(a) && i < len(z) && a[i] == z[i] {
		i++
	}
	j := 0
	for j < len(a)-i && j < len(z)-i && a[len(a)-1-j] == z[len(z)-1-j] {
		j++
	}
	cut := func(s string) string {
		from, to := max(0, i-keep), min(len(s), len(s)-j+keep)
		return oneLine(strings.ToValidUTF8(s[from:to], ""), 500)
	}
	return "..." + cut(a), "..." + cut(z)
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func union(a, b map[string]string) []string {
	m := map[string]bool{}
	for k := range a {
		m[k] = true
	}
	for k := range b {
		m[k] = true
	}
	return sortedKeys(m)
}

func (b *Toolbox) relatedObjects(ctx context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct{ Entity string }](raw)
	if err != nil {
		return "", err
	}
	own, e, err := b.exact(ctx, in.Entity)
	if err != nil {
		return "", err
	}
	if e.Namespace == telemetry.ClusterScope {
		return "", errors.New("related_objects needs a namespaced object")
	}
	self, err := parse(own[len(own)-1])
	if err != nil {
		return "", err
	}
	all, err := b.src.Objects.Objects(ctx, telemetry.ObjectQuery{Namespace: e.Namespace})
	err = b.saw("objects", err)
	if err != nil {
		return "", err
	}
	// The labels of the pods this object runs, or of the pod itself.
	labels := dig(self, "spec", "template", "metadata", "labels")
	if e.Kind == "Pod" {
		labels = dig(self, "metadata", "labels")
	}
	refs := map[string]bool{}
	references(podSpec(e.Kind, self), refs)
	lines := []string{}
	add := func(rel string, o telemetry.Object, m manifest) {
		lines = append(lines, fmt.Sprintf("%s %s %s", rel, o.Entity, status(m)))
	}
	for _, r := range list(dig(self, "metadata", "ownerReferences")) {
		lines = append(lines, fmt.Sprintf("owned by %s/%s/%s", e.Namespace, text(dig(r, "kind")), text(dig(r, "name"))))
	}
	for _, o := range latest(all) {
		if o.Entity == own[0].Entity {
			continue
		}
		m, err := parse(o)
		if err != nil {
			return "", err
		}
		for _, r := range list(dig(m, "metadata", "ownerReferences")) {
			if text(dig(r, "kind")) == e.Kind && text(dig(r, "name")) == e.Name {
				add("owns", o, m)
			}
		}
		if configLike[e.Kind] && dig(m, "metadata", "ownerReferences") == nil { // pods follow from their owner
			used := map[string]bool{}
			references(podSpec(o.Entity.Kind, m), used)
			if used[e.Kind+"/"+e.Name] {
				add("used by", o, m)
			}
		}
		switch o.Entity.Kind {
		case "Service":
			if labels != nil && matches(dig(m, "spec", "selector"), labels) {
				add("exposed by", o, m)
			}
		case "NetworkPolicy":
			if labels != nil && (dig(m, "spec", "podSelector", "matchLabels") == nil || matches(dig(m, "spec", "podSelector", "matchLabels"), labels)) {
				lines = append(lines, fmt.Sprintf("traffic limited by %s %s", o.Entity, oneLine(text(m["spec"]), 500)))
			}
		case "HorizontalPodAutoscaler":
			if text(dig(m, "spec", "scaleTargetRef", "kind")) == e.Kind && text(dig(m, "spec", "scaleTargetRef", "name")) == e.Name {
				add("scaled by", o, m)
			}
		case "ResourceQuota", "LimitRange":
			lines = append(lines, fmt.Sprintf("namespace limited by %s %s %s", o.Entity, status(m), oneLine(text(m["spec"]), 300)))
		case "ConfigMap", "Secret", "PersistentVolumeClaim", "ServiceAccount":
			if refs[o.Entity.Kind+"/"+o.Entity.Name] {
				add("uses", o, m)
			}
		case "Pod":
			if sel := dig(self, "spec", "selector"); sel != nil && (e.Kind == "Service" && matches(sel, dig(m, "metadata", "labels")) || matches(dig(sel, "matchLabels"), dig(m, "metadata", "labels"))) {
				add("runs", o, m)
			}
		}
	}
	if len(lines) == 0 {
		return "No related objects.\n", nil
	}
	return e.String() + "\n" + strings.Join(lines, "\n") + "\n", nil
}

// configLike are kinds that pods use but that do not name the pods.
var configLike = map[string]bool{"ConfigMap": true, "Secret": true, "PersistentVolumeClaim": true, "ServiceAccount": true}

func podSpec(kind string, m manifest) any {
	switch kind {
	case "Pod":
		return m["spec"]
	case "CronJob":
		return dig(m, "spec", "jobTemplate", "spec", "template", "spec")
	}
	return dig(m, "spec", "template", "spec")
}

// matches reports whether a non-empty selector is satisfied by labels.
func matches(sel, labels any) bool {
	s, ok := sel.(manifest)
	if !ok || len(s) == 0 {
		return false
	}
	for k, v := range s {
		if text(dig(labels, k)) != text(v) {
			return false
		}
	}
	return true
}

// references collects the config and storage a pod spec mounts or reads.
func references(v any, out map[string]bool) {
	switch x := v.(type) {
	case []any:
		for _, c := range x {
			references(c, out)
		}
	case manifest:
		for k, c := range x {
			name := text(dig(c, "name"))
			switch k {
			case "configMap", "configMapKeyRef", "configMapRef":
				out["ConfigMap/"+name] = true
			case "secretKeyRef", "secretRef":
				out["Secret/"+name] = true
			case "secret":
				if name == "" { // projected volumes write name, others secretName
					name = text(dig(c, "secretName"))
				}
				out["Secret/"+name] = true
			case "persistentVolumeClaim":
				out["PersistentVolumeClaim/"+text(dig(c, "claimName"))] = true
			case "serviceAccountName":
				out["ServiceAccount/"+text(c)] = true
			}
			references(c, out)
		}
	}
}
