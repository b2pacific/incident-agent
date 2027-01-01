package tools

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// set builds a ReplicaSet of Deployment s/d, created some minutes after
// midnight and seen at 00:50.
func set(name, uid string, created int, revision, history, image, password string) telemetry.Object {
	at := func(min int) string { return midnight.Add(time.Duration(min) * time.Minute).Format(time.RFC3339) }
	body := fmt.Sprintf(`{"metadata":{"creationTimestamp":%q,"annotations":{"deployment.kubernetes.io/revision":%q,"deployment.kubernetes.io/revision-history":%q},
		"ownerReferences":[{"kind":"Deployment","name":"d","uid":%q}],
		"managedFields":[{"manager":"kube-controller-manager","time":%q,"fieldsV1":{"f:metadata":{"f:annotations":{"f:deployment.kubernetes.io/revision":{}}}}}]},
		"spec":{"template":{"metadata":{"labels":{"app":"d","pod-template-hash":%q}},"spec":{"containers":[{"name":"app","image":%q,"env":[{"name":"DB_PASSWORD","value":%q}]}]}}}}`,
		at(created), revision, history, uid, at(40), name, image, password)
	return telemetry.Object{Entity: telemetry.Entity{Namespace: "s", Kind: "ReplicaSet", Name: name}, Seen: midnight.Add(50 * time.Minute), Body: json.RawMessage(body)}
}

func TestRolloutsShowOldValuesOnALiveCluster(t *testing.T) {
	f := fake{objs: []telemetry.Object{
		set("d-10", "u", 30, "10", "", "app:v3", "newhunter"), // 10 sorts after 9, not before it
		set("d-9", "u", 20, "9", "", "app:v2", "oldhunter"),
		set("d-old", "gone", 5, "8", "", "app:v0", "oldhunter"), // of an earlier Deployment with this name
	}}
	got := use(t, fakeBox(t, f), "object_changes", `{"kind":"Deployment","name":"d"}`)
	for _, want := range []string{
		"2026-01-15T00:30:00Z ROLLOUT s/Deployment/d revision 9 -> 10, pods now from s/ReplicaSet/d-10\n",
		"spec.template.spec.containers[app].image: app:v2 -> app:v3\n",
		"(the value changed, but is masked)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	for _, bad := range []string{"hunter", "pod-template-hash", "app:v0"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q in\n%s", bad, got)
		}
	}
	if got := use(t, fakeBox(t, f), "object_changes", `{"name":"other"}`); strings.Contains(got, "ROLLOUT") {
		t.Errorf("the name filter was ignored:\n%s", got)
	}
}

func TestRollbackIsNotDatedByTheOldReplicaSet(t *testing.T) {
	f := fake{objs: []telemetry.Object{
		set("d-a", "u", 10, "3", "1", "app:v1", "x"),
		set("d-b", "u", 20, "2", "", "app:v2", "x"),
	}}
	got := use(t, fakeBox(t, f), "object_changes", `{}`)
	for _, want := range []string{
		"2026-01-15T00:20:00Z ROLLOUT s/Deployment/d revision 1 -> 2, pods now from s/ReplicaSet/d-b\n    spec.template.spec.containers[app].image: app:v1 -> app:v2\n",
		"between 2026-01-15T00:20:00Z and 2026-01-15T00:40:00Z ROLLOUT s/Deployment/d revision 2 -> 3, pods now from s/ReplicaSet/d-a, going back to the template of revision 1\n    spec.template.spec.containers[app].image: app:v2 -> app:v1\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
}

func TestMissingRevisionsAreNamed(t *testing.T) {
	f := fake{objs: []telemetry.Object{set("d-a", "u", 10, "2", "", "app:v2", "x"), set("d-b", "u", 20, "5", "", "app:v5", "x")}}
	if got := use(t, fakeBox(t, f), "object_changes", `{}`); !strings.Contains(got, "revision 2 -> 5, pods now from s/ReplicaSet/d-b (the revisions between them are not kept)") {
		t.Errorf("got %s", got)
	}
}

func TestARecordedEditIsNotShownTwice(t *testing.T) {
	deployment := func(min int, image string) telemetry.Object {
		return telemetry.Object{Entity: telemetry.Entity{Namespace: "s", Kind: "Deployment", Name: "d"}, Seen: midnight.Add(time.Duration(min) * time.Minute),
			Body: json.RawMessage(`{"spec":{"template":{"spec":{"containers":[{"name":"app","image":"` + image + `"}]}}}}`)}
	}
	f := fake{objs: []telemetry.Object{deployment(15, "app:v1"), deployment(35, "app:v2"),
		set("d-a", "u", 10, "1", "", "app:v1", "x"), set("d-b", "u", 20, "2", "", "app:v2", "x")}}
	if got := use(t, fakeBox(t, f), "object_changes", `{}`); strings.Contains(got, "ROLLOUT") || !strings.Contains(got, "EDITED s/Deployment/d") {
		t.Errorf("got %s", got)
	}
	// The recording missed the version in between.
	f.objs = append(f.objs[:1], deployment(35, "app:v3"), f.objs[2], f.objs[3], set("d-c", "u", 30, "3", "", "app:v3", "x"))
	if got := use(t, fakeBox(t, f), "object_changes", `{}`); strings.Count(got, "ROLLOUT") != 2 {
		t.Errorf("got %s", got)
	}
}
