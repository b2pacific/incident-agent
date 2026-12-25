// Package profile captures and summarises Go pprof profiles.
package profile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/pprof/profile"
)

// Source implements telemetry.ProfileSource over net/http/pprof endpoints.
type Source struct {
	Endpoints map[string]string // service name to base URL
	Seconds   int               // length of a CPU profile, default 5
}

// Targets implements telemetry.ProfileSource.
func (s Source) Targets() []string {
	out := make([]string, 0, len(s.Endpoints))
	for k := range s.Endpoints {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Top implements telemetry.ProfileSource.
func (s Source) Top(ctx context.Context, target, kind string, limit int) (string, error) {
	base, ok := s.Endpoints[target]
	if !ok {
		return "", fmt.Errorf("no profile endpoint for %q", target)
	}
	sec := s.Seconds
	if sec <= 0 {
		sec = 5
	}
	path := map[string]string{"cpu": fmt.Sprintf("profile?seconds=%d", sec), "heap": "heap", "goroutine": "goroutine"}[kind]
	if path == "" {
		return "", fmt.Errorf("unknown profile kind %q", kind)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(sec+20)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/debug/pprof/"+path, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req) // #nosec G704 -- operator-configured address
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", errors.Join(fmt.Errorf("profile of %s: %s", target, resp.Status), resp.Body.Close())
	}
	p, err := profile.Parse(io.LimitReader(resp.Body, 64<<20))
	if err := errors.Join(err, resp.Body.Close()); err != nil {
		return "", fmt.Errorf("profile of %s: %w", target, err)
	}
	return Summarise(p, target+" "+kind, limit), nil
}

// Summarise lists the functions that use most and the heaviest call paths.
func Summarise(p *profile.Profile, title string, limit int) string {
	vi := len(p.SampleType) - 1 // cpu: nanoseconds; heap: bytes in use
	unit := p.SampleType[vi].Unit
	flat, cum, paths := map[string]int64{}, map[string]int64{}, map[string]int64{}
	var total int64
	for _, s := range p.Sample {
		v := s.Value[vi]
		total += v
		var stack []string // leaf first
		for _, l := range s.Location {
			for _, ln := range l.Line {
				if ln.Function != nil {
					stack = append(stack, ln.Function.Name)
				}
			}
		}
		if len(stack) == 0 {
			continue
		}
		flat[stack[0]] += v
		seen := map[string]bool{}
		for _, f := range stack {
			if !seen[f] {
				seen[f] = true
				cum[f] += v
			}
		}
		paths[hotPath(stack)] += v
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Profile of %s. Total %s.\n", title, amount(total, unit))
	if p.DurationNanos > 0 && unit == "nanoseconds" {
		fmt.Fprintf(&b, "Captured over %s, so %.2f CPU cores were busy.\n", time.Duration(p.DurationNanos).Round(time.Millisecond), float64(total)/float64(p.DurationNanos))
	}
	if total == 0 {
		return b.String()
	}
	table := func(head string, m map[string]int64, n int) {
		b.WriteString(head + "\n")
		for _, k := range top(m, n) {
			fmt.Fprintf(&b, "  %5.1f%% %10s  %s\n", 100*float64(m[k])/float64(total), amount(m[k], unit), k)
		}
	}
	table("Functions by their own use:", flat, limit)
	table("Functions including what they call:", cum, limit)
	table("Heaviest call paths, caller to callee:", paths, 5)
	return b.String()
}

// hotPath keeps the application part of a stack, which names the code to fix.
func hotPath(stack []string) string {
	var out []string
	for i := len(stack) - 1; i >= 0; i-- {
		f := stack[i]
		if strings.HasPrefix(f, "runtime.") || strings.HasPrefix(f, "net/http.") {
			continue
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return stack[len(stack)-1]
	}
	if len(out) > 6 {
		out = append(out[:5], out[len(out)-1])
	}
	return strings.Join(out, " -> ")
}

func top(m map[string]int64, n int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool {
		if m[ks[i]] != m[ks[j]] {
			return m[ks[i]] > m[ks[j]]
		}
		return ks[i] < ks[j]
	})
	return ks[:min(n, len(ks))]
}

func amount(v int64, unit string) string {
	switch unit {
	case "nanoseconds":
		return time.Duration(v).Round(time.Millisecond).String()
	case "bytes":
		return fmt.Sprintf("%.1fMB", float64(v)/(1<<20))
	}
	return fmt.Sprintf("%d", v)
}
