// Package bench measures the agent on ITBench-AA, a public set of recorded
// Kubernetes incidents with known causes.
package bench

import (
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Truth is the part of a ground truth file that scoring needs.
type Truth struct {
	Groups  []Group    `yaml:"groups"`
	Aliases [][]string `yaml:"aliases"`
}

// Group describes one entity by patterns on its name.
type Group struct {
	ID        string   `yaml:"id"`
	Kind      string   `yaml:"kind"`
	Namespace string   `yaml:"namespace"`
	Name      string   `yaml:"name"` // used by a few groups that have no filter
	Filter    []string `yaml:"filter"`
	RootCause bool     `yaml:"root_cause"`
	patterns  []*regexp.Regexp
}

// ParseTruth reads a ground truth file in either layout that the dataset uses.
func ParseTruth(data []byte) (*Truth, error) {
	var f struct {
		Truth `yaml:",inline"`
		Spec  *Truth `yaml:"spec"`
	}
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	t := f.Truth
	if f.Spec != nil {
		t = *f.Spec
	}
	root := false
	for i := range t.Groups {
		g := &t.Groups[i]
		root = root || g.RootCause
		if len(g.Filter) == 0 && g.Name != "" {
			g.Filter = []string{"^" + regexp.QuoteMeta(g.Name) + "$"}
		}
		for _, p := range g.Filter {
			re, err := compile(p)
			if err != nil {
				return nil, fmt.Errorf("group %s: %w", g.ID, err)
			}
			g.patterns = append(g.patterns, re)
		}
	}
	if !root {
		return nil, fmt.Errorf("no root cause among %d groups", len(t.Groups))
	}
	return &t, nil
}

// compile reads a pattern of the dataset. Most are regular expressions, but a
// few are shell patterns such as "*" and "*.*", which both mean any name.
func compile(p string) (*regexp.Regexp, error) {
	if re, err := regexp.Compile(p); err == nil {
		return re, nil
	}
	p = strings.ReplaceAll(p, "*.*", "*")
	return regexp.Compile("^" + strings.ReplaceAll(regexp.QuoteMeta(p), `\*`, ".*") + "$")
}

// Score is the result of one answer.
type Score struct {
	Causes      int      `json:"causes"`      // independent root causes in the truth
	Hits        int      `json:"hits"`        // of those, named
	False       []string `json:"false"`       // named, but not a root cause
	Value       float64  `json:"value"`       // precision if every cause was found, else 0
	FoundAll    bool     `json:"found_all"`   // every cause was found
	NoAnswer    bool     `json:"no_answer"`   // nothing was named
	Explanation []string `json:"explanation"` // how each name was matched
}

// workloads are kinds that describe the same running thing. The truth often
// lists only the pod where a person would name the Deployment.
var workloads = map[string]bool{"pod": true, "deployment": true, "replicaset": true, "statefulset": true, "daemonset": true}

// launches reports whether kind is a Chaos Mesh Schedule and want is a kind of
// experiment, which a Schedule starts under its own name plus a suffix.
func launches(kind, want string) bool {
	return kind == "schedule" && strings.HasSuffix(want, "chaos")
}

func (g Group) match(e telemetry.Entity) bool {
	kind, want := strings.ToLower(e.Kind), strings.ToLower(g.Kind)
	names := []string{e.Name}
	if kind != want && !launches(kind, want) {
		if !workloads[kind] || !workloads[want] {
			return false
		}
	}
	if workloads[kind] && kind != "pod" {
		// As if it were one of its pods. Some patterns for a Deployment are
		// written for the names of its pods too.
		names = append(names, e.Name+"-0")
	}
	if g.Namespace != "" && !strings.EqualFold(g.Namespace, e.Namespace) && e.Namespace != telemetry.ClusterScope {
		return false
	}
	for _, re := range g.patterns {
		for _, n := range names {
			if re.MatchString(n) {
				return true
			}
		}
	}
	return false
}

// aliasGroups returns a function that maps the ID of a group to one ID for all
// of its aliases.
func (t *Truth) aliasGroups() func(string) string {
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			return find(p)
		}
		return x
	}
	for _, a := range t.Aliases {
		for _, id := range a[min(1, len(a)):] {
			if x, y := find(a[0]), find(id); x != y {
				parent[y] = x
			}
		}
	}
	return find
}

// Visible reports whether every root cause appears among the recorded
// entities. Some recordings leave out the object that caused the incident, and
// then no answer that sticks to the evidence can score.
func (t *Truth) Visible(recorded []telemetry.Entity) bool {
	find := t.aliasGroups()
	missing := map[string]bool{}
	for _, g := range t.Groups {
		if g.RootCause {
			missing[find(g.ID)] = true
		}
	}
	for _, g := range t.Groups {
		if !missing[find(g.ID)] {
			continue
		}
		for _, e := range recorded {
			if g.match(e) {
				delete(missing, find(g.ID))
				break
			}
		}
	}
	return len(missing) == 0
}

// Score applies the benchmark's rule: an answer that misses a root cause gets
// nothing, and one that finds all of them gets its precision. Aliases count as
// one entity. Names are matched with the patterns of the dataset.
func (t *Truth) Score(named []telemetry.Entity) Score {
	find := t.aliasGroups()
	roots := map[string]bool{}
	for _, g := range t.Groups {
		if g.RootCause {
			roots[find(g.ID)] = true
		}
	}
	s := Score{Causes: len(roots), NoAnswer: len(named) == 0}
	hit, wrong := map[string]bool{}, map[string]bool{}
	for _, e := range named {
		group := ""
		for _, g := range t.Groups {
			if g.match(e) {
				id := find(g.ID)
				if group == "" || roots[id] { // a name that fits several groups gets the benefit of the doubt
					group = id
				}
				if roots[id] {
					break
				}
			}
		}
		switch {
		case group == "":
			s.False = append(s.False, e.String())
			s.Explanation = append(s.Explanation, e.String()+": not in the truth")
		case roots[group]:
			hit[group] = true
			s.Explanation = append(s.Explanation, e.String()+": root cause "+group)
		default:
			if !wrong[group] {
				wrong[group] = true
				s.False = append(s.False, e.String())
			}
			s.Explanation = append(s.Explanation, e.String()+": only a symptom, "+group)
		}
	}
	s.Hits = len(hit)
	s.FoundAll = s.Hits == s.Causes
	if s.FoundAll {
		s.Value = float64(s.Hits) / float64(s.Hits+len(s.False))
	}
	return s
}
