package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/config"
	"github.com/b2pacific/incident-agent/internal/mcpserver"
	"github.com/b2pacific/incident-agent/internal/server"
	"github.com/b2pacific/incident-agent/internal/telemetry"
	"github.com/b2pacific/incident-agent/internal/tools"
)

func serve(ctx context.Context, args []string, _, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var m modelFlags
	m.add(fs)
	cfg := server.Config{Token: os.Getenv("INCIDENT_AGENT_TOKEN"), SlackURL: os.Getenv("SLACK_WEBHOOK_URL"), Log: slog.New(slog.NewJSONHandler(stderr, nil))}
	path := fs.String("config", "", "YAML file that lists live systems to read")
	addr := fs.String("addr", "127.0.0.1:8080", "address to listen on")
	fs.StringVar(&cfg.Dir, "dir", "investigations", "where results are kept")
	fs.StringVar(&cfg.ExternalURL, "external-url", "", "address of this server, for links in Slack")
	fs.IntVar(&cfg.Workers, "workers", 1, "investigations at the same time")
	fs.IntVar(&cfg.Queue, "queue", 20, "investigations that may wait")
	fs.DurationVar(&cfg.Lookback, "lookback", time.Hour, "telemetry to read before the first alert")
	fs.DurationVar(&cfg.Settle, "settle", time.Minute, "wait before starting, so that evidence can arrive")
	fs.DurationVar(&cfg.Cooldown, "cooldown", 30*time.Minute, "ignore repeats of an alert group for this long")
	fs.DurationVar(&cfg.Timeout, "timeout", 20*time.Minute, "limit for one investigation")
	fs.DurationVar(&cfg.Keep, "keep", 0, "delete finished investigations after this long, such as 2160h; 0 keeps them")
	fs.Float64Var(&cfg.DailyCost, "daily-cost", 50, "start nothing new once 24 hours have cost this many US dollars; 0 for no limit")
	fs.Usage = func() {
		_, _ = io.WriteString(stderr, "INCIDENT_AGENT_TOKEN must hold a token of at least 16 characters. SLACK_WEBHOOK_URL is optional.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("-config is required")
	}
	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	open, err := c.Open()
	if err != nil {
		return err
	}
	inv, skeptic, err := m.open()
	if err != nil {
		return err
	}
	cfg.Investigate = func(ctx context.Context, name string, w telemetry.Window, began time.Time) (*agent.Result, error) {
		src := open(name, w)
		src.Began = began
		return agent.Investigate(ctx, inv, skeptic, src, "", m.cfg)
	}
	s, err := server.New(cfg)
	if err != nil {
		return err
	}
	h := &http.Server{Addr: *addr, Handler: s, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	workers := make(chan struct{})
	go func() { s.Work(ctx); close(workers) }()
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		stopped <- h.Shutdown(grace)
	}()
	cfg.Log.Info("listening", "addr", *addr, "model", inv.Name())
	if err := h.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	err = <-stopped
	<-workers
	return err
}

func serveMCP(ctx context.Context, args []string, _, stderr io.Writer) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var where sourceFlags
	where.add(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	open, err := where.opener()
	if err != nil {
		return err
	}
	boxes := &freshBox{open: open, ledger: &tools.Ledger{}, maxAge: time.Minute}
	box, err := boxes.get(ctx)
	if err != nil {
		return err
	}
	return mcpserver.New(box, boxes.get, version).Run(ctx, &mcp.StdioTransport{})
}

// freshBox renews a toolbox, so that "the last hour" stays true. The ledger
// stays the same, and with it the evidence IDs.
type freshBox struct {
	open   func() telemetry.Sources
	ledger *tools.Ledger
	maxAge time.Duration

	mu  sync.Mutex
	at  time.Time
	box *tools.Toolbox
}

func (f *freshBox) get(ctx context.Context) (*tools.Toolbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.box != nil && time.Since(f.at) < f.maxAge {
		return f.box, nil
	}
	box, err := tools.New(ctx, f.open(), f.ledger)
	if err != nil {
		return nil, err
	}
	f.box, f.at = box, time.Now()
	return box, nil
}
