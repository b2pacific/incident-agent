package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/b2pacific/incident-agent/internal/config"
	"github.com/b2pacific/incident-agent/internal/telemetry"
	"github.com/b2pacific/incident-agent/internal/tools"
)

func run(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var o, e bytes.Buffer
	err = dispatch(context.Background(), args, &o, &e)
	return o.String(), e.String(), err
}

func TestDemo(t *testing.T) {
	dir := t.TempDir()
	out, log, err := run(t, "demo", "-out", dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"**shop/ConfigMap/cart-config (high confidence)**", "Skeptic: **upheld**", "ads ran out of memory"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(log, "scripted") || strings.Contains(log, "-> error") || strings.Contains(log, "returned with") {
		t.Errorf("log = %s", log)
	}
	if page, err := os.ReadFile(filepath.Join(dir, "report.html")); err != nil || !bytes.Contains(page, []byte("second attempt")) {
		t.Errorf("report.html: %v", err)
	}
}

func TestToolByHand(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := run(t, "demo", "-write-snapshot", dir); err != nil {
		t.Fatal(err)
	}
	if out, _, err := run(t, "tool", "-snapshot", dir); err != nil || !strings.Contains(out, "list_alerts") {
		t.Errorf("list of tools: %v\n%s", err, out)
	}
	if out, _, err := run(t, "tool", "-snapshot", dir, "object_changes"); err != nil || !strings.Contains(out, "DB_POOL_SIZE: 50 -> 2") {
		t.Errorf("object_changes: %v\n%s", err, out)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"nope"}, {"investigate"}, {"investigate", "-snapshot", "a", "-config", "b"}, {"serve"}, {"bench"}, {"bench", "nope"}, {"bench", "fetch", "-scenarios", "10"}, {"bench", "report", "-out", t.TempDir()}} {
		if _, _, err := run(t, args...); err == nil {
			t.Errorf("%v succeeded", args)
		}
	}
	if out, _, err := run(t); err != nil || !strings.Contains(out, "Usage") {
		t.Errorf("no arguments: %v %s", err, out)
	}
}

func TestScenarioSplits(t *testing.T) {
	for split, want := range map[string]int{"dev": 7, "held-out": 33, "all": 40, "3,105": 2} {
		if got, err := scenarios(split); err != nil || len(got) != want {
			t.Errorf("%s: %v, %v; want %d", split, got, err, want)
		}
	}
}

func TestPeriodMovesAlong(t *testing.T) {
	opened := 0
	f := &freshBox{ledger: &tools.Ledger{}, maxAge: time.Hour, open: func() telemetry.Sources {
		opened++
		return telemetry.Sources{Window: config.Last(time.Hour)}
	}}
	get := func() *tools.Toolbox {
		b, err := f.get(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	first := get()
	if get() != first || opened != 1 {
		t.Errorf("opened %d times within the hour", opened)
	}
	f.at = f.at.Add(-2 * time.Hour)
	if b := get(); !b.Sources().Window.End.After(first.Sources().Window.End) {
		t.Error("the period did not move")
	}
}
