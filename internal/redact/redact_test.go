package redact

import (
	"fmt"
	"strings"
	"testing"
)

func TestTextMasksCredentials(t *testing.T) {
	for _, in := range []string{
		"password=hunter22", `"api_key": "abcd1234"`, "DB_PASSWORD: hunter22",
		"postgres://app:hunter22@db:5432/x", "Authorization: Bearer hunter22hunter22",
		"key AKIAABCDEFGHIJKLMNOP", "eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl",
		"-----BEGIN PRIVATE KEY-----\nhunter22\n-----END PRIVATE KEY-----",
	} {
		got := Text(in)
		if !strings.Contains(got, mask) || strings.Contains(got, "hunter22") || strings.Contains(got, "abcd1234") {
			t.Errorf("Text(%q) = %q", in, got)
		}
	}
}

func TestTextKeepsDiagnostics(t *testing.T) {
	for _, in := range []string{
		"connection pool exhausted after 30s", "OOMKilled exit code 137",
		"GET http://cart:8080/cart 500", "token bucket is empty",
	} {
		if got := Text(in); got != in {
			t.Errorf("Text(%q) = %q", in, got)
		}
	}
}

func TestManifest(t *testing.T) {
	secret := map[string]any{"kind": "Secret", "data": map[string]any{"x": "aHVudGVy"}}
	Manifest(secret)
	pod := map[string]any{"kind": "Pod", "spec": map[string]any{"env": []any{
		map[string]any{"name": "DB_PASSWORD", "value": "hunter"},
		map[string]any{"name": "POOL_SIZE", "value": "5"},
	}}}
	Manifest(pod)
	if s := fmt.Sprint(secret, pod); strings.Contains(s, "hunter") || strings.Contains(s, "aHVudGVy") || !strings.Contains(s, "value:5") {
		t.Errorf("got %s", s)
	}
}

func TestTextMasksWholeValues(t *testing.T) {
	for _, in := range []string{
		"redis://:hunter22@cache:6379", `{"msg":"{\"password\":\"hunter22\"}"}`, `password="correct hunter22"`,
		`"password": "abc,hunter22"`, `token: 'a b hunter22'`, `"secret":"a\"hunter22"`,
	} {
		got := Text(in)
		if !strings.Contains(got, mask) || strings.Contains(got, "hunter22") {
			t.Errorf("Text(%q) = %q", in, got)
		}
		if again := Text(got); again != got {
			t.Errorf("masking twice changes %q to %q", got, again)
		}
	}
	if got := Text(`{"password":"x","level":"error"}`); !strings.Contains(got, `"level":"error"`) {
		t.Errorf("masked too much: %s", got)
	}
}

func TestManifestMasksKeysButNotReferences(t *testing.T) {
	m := map[string]any{"kind": "ConfigMap", "data": map[string]any{"DB_PASSWORD": "hunter", "POOL": "5"}, "spec": map[string]any{"secretName": "cart-db"}}
	Manifest(m)
	if s := fmt.Sprint(m); strings.Contains(s, "hunter") || !strings.Contains(s, "POOL:5") || !strings.Contains(s, "secretName:cart-db") {
		t.Errorf("got %s", s)
	}
}
