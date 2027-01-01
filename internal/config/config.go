// Package config reads the file that describes where telemetry lives.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/b2pacific/incident-agent/internal/changes"
	"github.com/b2pacific/incident-agent/internal/live"
	"github.com/b2pacific/incident-agent/internal/profile"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Config lists the systems to read. Leave one out and its tools disappear.
type Config struct {
	Prometheus *live.Endpoint    `yaml:"prometheus"`
	Loki       *live.Loki        `yaml:"loki"`
	Jaeger     *live.Endpoint    `yaml:"jaeger"`
	Kubernetes *Kubernetes       `yaml:"kubernetes"`
	Repos      []string          `yaml:"repos"`
	Profiles   map[string]string `yaml:"profiles"` // service to pprof base URL
}

// Kubernetes selects a cluster. All fields may be empty inside a cluster.
type Kubernetes struct {
	Kubeconfig string   `yaml:"kubeconfig"`
	Context    string   `yaml:"context"`
	Namespaces []string `yaml:"namespaces"`
}

var reEnv = regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]*)\}`)

// Load reads a YAML file. ${NAME} takes a value from the environment, so
// credentials stay out of the file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-chosen
	if err != nil {
		return nil, err
	}
	var missing error
	data = reEnv.ReplaceAllFunc(data, func(m []byte) []byte {
		name := string(m[2 : len(m)-1])
		v, ok := os.LookupEnv(name)
		if !ok {
			missing = errors.Join(missing, fmt.Errorf("%s: environment variable %s is not set", path, name))
		}
		return []byte(v)
	})
	if missing != nil {
		return nil, missing
	}
	var c Config
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// An empty section reads as an absent one, and its tools would be missing
	// without a word.
	var sections map[string]any
	if err := yaml.Unmarshal(data, &sections); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if v, ok := sections["kubernetes"]; ok && v == nil {
		c.Kubernetes = &Kubernetes{} // inside a cluster there is nothing to fill in
	}
	urls := map[string]string{}
	if c.Prometheus != nil {
		urls["prometheus"] = c.Prometheus.URL
	}
	if c.Loki != nil {
		urls["loki"] = c.Loki.URL
	}
	if c.Jaeger != nil {
		urls["jaeger"] = c.Jaeger.URL
	}
	for _, name := range []string{"prometheus", "loki", "jaeger"} {
		if _, ok := sections[name]; ok && urls[name] == "" {
			return nil, fmt.Errorf("%s: %s needs a url; remove the section to go without it", path, name)
		}
	}
	return &c, nil
}

// Open returns a function that gives the sources for a period, so that one set
// of connections serves many investigations.
func (c *Config) Open() (func(name string, w telemetry.Window) telemetry.Sources, error) {
	var s telemetry.Sources
	if c.Prometheus != nil {
		p := live.Prometheus{Endpoint: *c.Prometheus}
		s.Alerts, s.Metrics = p, p
	}
	if c.Loki != nil {
		s.Logs = *c.Loki
	}
	if c.Jaeger != nil {
		s.Traces = live.Jaeger{Endpoint: *c.Jaeger}
	}
	if k := c.Kubernetes; k != nil {
		src, err := live.OpenKubernetes(k.Kubeconfig, k.Context, k.Namespaces)
		if err != nil {
			return nil, err
		}
		s.Objects, s.Events = src, src
	}
	if len(c.Repos) > 0 {
		g, err := changes.Open(c.Repos)
		if err != nil {
			return nil, err
		}
		s.Commits = g
	}
	if len(c.Profiles) > 0 {
		s.Profiles = profile.Source{Endpoints: c.Profiles}
	}
	if s.Alerts == nil && s.Logs == nil && s.Traces == nil && s.Objects == nil && s.Commits == nil && s.Profiles == nil {
		return nil, errors.New("the configuration names no telemetry source")
	}
	return func(name string, w telemetry.Window) telemetry.Sources {
		out := s
		out.Name, out.Window = name, w
		return out
	}, nil
}

// Last is the period of the given length that ends now.
func Last(d time.Duration) telemetry.Window {
	now := time.Now().UTC()
	return telemetry.Window{Start: now.Add(-d), End: now}
}
