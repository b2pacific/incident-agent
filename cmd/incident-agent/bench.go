package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/bench"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func benchmark(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("say what to do: bench fetch, bench run or bench report")
	}
	fs := flag.NewFlagSet("bench "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "data", "directory of the dataset")
	out := fs.String("out", "runs", "directory of the results")
	which := func() *string {
		return fs.String("scenarios", "dev", "dev, held-out, all, or numbers such as 3,26")
	}
	switch args[0] {
	case "fetch":
		sel := which()
		metrics := fs.Bool("metrics", true, "also download metrics, which are more than half of the data")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ns, err := scenarios(*sel)
		if err != nil {
			return err
		}
		return bench.Fetch(ctx, *data, ns, *metrics, stderr)
	case "run":
		sel := which()
		var m modelFlags
		m.add(fs)
		repeats := fs.Int("repeats", 1, "runs of each scenario")
		variant := fs.String("variant", "", "name for these settings in the report (default: built from the model)")
		timeout := fs.Duration("timeout", 30*time.Minute, "limit for one run")
		verbose := fs.Bool("v", false, "show each step")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ns, err := scenarios(*sel)
		if err != nil {
			return err
		}
		inv, skeptic, err := m.open()
		if err != nil {
			return err
		}
		if *variant == "" {
			*variant = regexp.MustCompile(`[^a-zA-Z0-9.]+`).ReplaceAllString(m.model, "-")
			if m.cfg.NoSkeptic {
				*variant += "-no-skeptic"
			}
		}
		if *verbose {
			m.cfg.Progress = progress(stderr)
		}
		return bench.Run(ctx, bench.Plan{
			Data: *data, Out: *out, Variant: *variant, Scenarios: ns, Repeats: *repeats,
			Investigate: func(ctx context.Context, src telemetry.Sources) (*agent.Result, error) {
				m.cfg.Strict = true // an outage of the skeptic must not count as an answer
				ctx, cancel := context.WithTimeout(ctx, *timeout)
				defer cancel()
				src.Name = "Recorded incident" // the scenario number could be a hint
				return agent.Investigate(ctx, inv, skeptic, src, "", m.cfg)
			},
			Progress: func(s string) { _, _ = fmt.Fprintln(stderr, s) },
		})
	case "report":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		lines, details, err := bench.Report(*data, *out)
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			return fmt.Errorf("no results in %s", *out)
		}
		_, err = io.WriteString(stdout, bench.Markdown(lines, details))
		return err
	}
	return fmt.Errorf("unknown bench command %q", args[0])
}

func scenarios(s string) ([]int, error) {
	var out []int
	switch s {
	case "all", "dev", "held-out":
		for _, n := range bench.Scenarios {
			if s == "all" || bench.DevSplit[n] == (s == "dev") {
				out = append(out, n)
			}
		}
		return out, nil
	}
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || !slices.Contains(bench.Scenarios, n) {
			return nil, fmt.Errorf("scenario %q is not one of %v", f, bench.Scenarios)
		}
		out = append(out, n)
	}
	return out, nil
}
