package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadAndOpen(t *testing.T) {
	t.Setenv("LOKI_TOKEN", "abc")
	c, err := Load(write(t, `
prometheus: {url: "http://p:9090"}
loki:
  url: http://l:3100
  headers: {Authorization: "Bearer ${LOKI_TOKEN}"}
  service_label: app
profiles: {cart: "http://cart:6060"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Loki.Headers["Authorization"] != "Bearer abc" || c.Loki.ServiceLabel != "app" || c.Loki.URL != "http://l:3100" {
		t.Errorf("loki = %+v", c.Loki)
	}
	open, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	s := open("x", Last(time.Hour))
	if s.Metrics == nil || s.Alerts == nil || s.Logs == nil || s.Profiles == nil || s.Traces != nil || s.Objects != nil || s.Window.End.Sub(s.Window.Start) != time.Hour {
		t.Errorf("sources = %+v", s)
	}
}

func TestLoadRejects(t *testing.T) {
	for in, want := range map[string]string{
		"loki: {url: \"${NOT_SET_ANYWHERE}\"}": "NOT_SET_ANYWHERE",
		"prometeus: {url: x}":                  "prometeus",
	} {
		if _, err := Load(write(t, in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Load(%q) = %v, want an error naming %s", in, err, want)
		}
	}
	c, err := Load(write(t, "repos: []"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(); err == nil {
		t.Error("a configuration without sources was accepted")
	}
}

func TestEmptySections(t *testing.T) {
	for _, in := range []string{"prometheus:", "loki: {service_label: app}", "jaeger: {}"} {
		if _, err := Load(write(t, in)); err == nil || !strings.Contains(err.Error(), "needs a url") {
			t.Errorf("Load(%q) = %v", in, err)
		}
	}
	if c, err := Load(write(t, "kubernetes:")); err != nil || c.Kubernetes == nil {
		t.Errorf("kubernetes without values = %+v, %v; want the cluster it runs in", c, err)
	}
}
