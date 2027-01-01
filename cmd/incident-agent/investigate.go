package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/config"
	"github.com/b2pacific/incident-agent/internal/fixture"
	"github.com/b2pacific/incident-agent/internal/llm"
	"github.com/b2pacific/incident-agent/internal/report"
	"github.com/b2pacific/incident-agent/internal/snapshot"
	"github.com/b2pacific/incident-agent/internal/telemetry"
	"github.com/b2pacific/incident-agent/internal/tools"
)

// modelFlags are shared by every command that runs an agent.
type modelFlags struct {
	model, skeptic, effort, ollama string
	context                        int
	cfg                            agent.Config
}

func (m *modelFlags) add(fs *flag.FlagSet) {
	fs.StringVar(&m.model, "model", "claude-opus-5-6", "model that investigates")
	fs.StringVar(&m.skeptic, "skeptic", "", "model that challenges the answer (default: same as -model)")
	fs.BoolVar(&m.cfg.NoSkeptic, "no-skeptic", false, "skip the second opinion")
	fs.StringVar(&m.effort, "effort", "medium", "Claude effort: low, medium, high, xhigh or max")
	fs.StringVar(&m.ollama, "ollama-url", os.Getenv("OLLAMA_URL"), "address of Ollama (default http://127.0.0.1:11434)")
	fs.IntVar(&m.context, "context", 32768, "context length for Ollama models")
	fs.IntVar(&m.cfg.MaxTurns, "max-turns", 40, "most turns the investigator may take")
	fs.Float64Var(&m.cfg.MaxCostUSD, "max-cost", 5, "stop once a run has cost this many US dollars; 0 for no limit")
}

func (m *modelFlags) open() (inv, skeptic llm.Provider, err error) {
	o := llm.Options{Effort: m.effort, BaseURL: m.ollama, ContextLen: m.context}
	if inv, err = llm.Open(m.model, o); err != nil {
		return nil, nil, err
	}
	if m.skeptic == "" {
		return inv, inv, nil
	}
	skeptic, err = llm.Open(m.skeptic, o)
	return inv, skeptic, err
}

func progress(w io.Writer) func(agent.Step) {
	return func(s agent.Step) {
		in := string(s.Input)
		if len(in) > 110 {
			in = in[:110] + "..."
		}
		res := s.Result
		if len(res) > 160 {
			res = res[:160] + "..."
		}
		_, _ = fmt.Fprintf(w, "%-12s %2d  %s %s -> %s\n", s.By, s.Turn, s.Action, in, res)
	}
}

func investigate(ctx context.Context, args []string, stdout, stderr io.Writer) (err error) {
	fs := flag.NewFlagSet("investigate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var m modelFlags
	m.add(fs)
	var where sourceFlags
	where.add(fs)
	question := fs.String("question", "", "what you already know or want answered")
	out := fs.String("out", "", "directory for report.html, report.md, result.json and replies.jsonl")
	quiet := fs.Bool("quiet", false, "do not show progress")
	if err := fs.Parse(args); err != nil {
		return err
	}
	src, err := where.open()
	if err != nil {
		return err
	}
	inv, skeptic, err := m.open()
	if err != nil {
		return err
	}
	if !*quiet {
		m.cfg.Progress = progress(stderr)
	}
	if *out != "" {
		if err := os.MkdirAll(*out, 0o750); err != nil {
			return err
		}
		f, err := os.Create(filepath.Join(*out, "replies.jsonl")) // #nosec G304 -- operator-chosen
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, f.Close()) }()
		same := inv == skeptic
		inv = llm.Record(inv, f)
		if same { // one recorder, so that a replay sees the chats in order
			skeptic = inv
		} else {
			skeptic = llm.Record(skeptic, f)
		}
	}
	res, err := agent.Investigate(ctx, inv, skeptic, src, *question, m.cfg)
	if err != nil {
		return err
	}
	if *out != "" {
		if err := save(*out, res); err != nil {
			return err
		}
	}
	_, err = io.WriteString(stdout, report.Markdown(res))
	return err
}

// sourceFlags choose between a recorded incident and live systems.
type sourceFlags struct {
	snapshot, config, name, since string
	last                          time.Duration
}

func (f *sourceFlags) add(fs *flag.FlagSet) {
	fs.StringVar(&f.snapshot, "snapshot", "", "directory with a recorded incident")
	fs.StringVar(&f.config, "config", "", "YAML file that lists live systems to read")
	fs.StringVar(&f.name, "name", "Live incident", "name of a live incident, for the report")
	fs.DurationVar(&f.last, "last", time.Hour, "with -config, the period to read, ending now")
	fs.StringVar(&f.since, "since", "", "with -config, read from this RFC 3339 time instead of -last")
}

func (f *sourceFlags) open() (telemetry.Sources, error) {
	now, err := f.opener()
	if err != nil {
		return telemetry.Sources{}, err
	}
	return now(), nil
}

// opener returns a function that gives the sources for the period that ends
// when it is called. A recorded incident is always the same.
func (f *sourceFlags) opener() (func() telemetry.Sources, error) {
	if (f.snapshot == "") == (f.config == "") {
		return nil, errors.New("give either -snapshot or -config")
	}
	if f.snapshot != "" {
		src, err := snapshot.Open(f.snapshot)
		return func() telemetry.Sources { return src }, err
	}
	c, err := config.Load(f.config)
	if err != nil {
		return nil, err
	}
	open, err := c.Open()
	if err != nil {
		return nil, err
	}
	var since time.Time
	if f.since != "" {
		if since, err = time.Parse(time.RFC3339, f.since); err != nil {
			return nil, fmt.Errorf("-since: %w", err)
		}
		if !since.Before(time.Now()) {
			return nil, errors.New("-since must be in the past")
		}
	}
	return func() telemetry.Sources {
		w := config.Last(f.last)
		if !since.IsZero() {
			w.Start = since
		}
		return open(f.name, w)
	}, nil
}

func save(dir string, res *agent.Result) error {
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	var page strings.Builder
	if err := report.HTML(&page, res); err != nil {
		return err
	}
	for name, body := range map[string]string{"result.json": string(data), "report.md": report.Markdown(res), "report.html": page.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func tool(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("tool", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var where sourceFlags
	where.add(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	src, err := where.open()
	if err != nil {
		return err
	}
	box, err := tools.New(ctx, src, &tools.Ledger{})
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		for _, t := range box.Tools() {
			if _, err := fmt.Fprintf(stdout, "%-16s %s\n", t.Name, t.Description); err != nil {
				return err
			}
		}
		return nil
	}
	in := "{}"
	if fs.NArg() > 1 {
		in = fs.Arg(1)
	}
	text, isErr := box.Call(ctx, "you", fs.Arg(0), json.RawMessage(in))
	if isErr {
		return errors.New(strings.TrimPrefix(text, "Error: "))
	}
	_, err = io.WriteString(stdout, text)
	return err
}

//go:embed demo.jsonl
var demoReplies string

// demo runs the real loop, tools and checks over the synthetic incident. Only
// the model's replies are scripted.
func demo(ctx context.Context, args []string, stdout, stderr io.Writer) (err error) {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keep := fs.String("write-snapshot", "", "only write the synthetic incident to this directory")
	out := fs.String("out", "", "directory for the report files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keep != "" {
		return fixture.Write(*keep)
	}
	dir, err := os.MkdirTemp("", "incident-agent-demo-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	if err := fixture.Write(dir); err != nil {
		return err
	}
	src, err := snapshot.Open(dir)
	if err != nil {
		return err
	}
	src.Name = "Cart errors in the demo shop"
	if _, err := io.WriteString(stderr, "The model's replies in this demo are scripted. The tools, the checks and the loop are real.\n\n"); err != nil {
		return err
	}
	p, err := llm.Replay(strings.NewReader(demoReplies))
	if err != nil {
		return err
	}
	res, err := agent.Investigate(ctx, p, p, src, "", agent.Config{Progress: progress(stderr)})
	if err != nil {
		return err
	}
	if *out != "" {
		if err := os.MkdirAll(*out, 0o750); err != nil {
			return err
		}
		if err := save(*out, res); err != nil {
			return err
		}
	}
	_, err = io.WriteString(stdout, report.Markdown(res))
	return err
}
