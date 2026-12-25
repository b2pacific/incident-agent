package bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/llm"
	"github.com/b2pacific/incident-agent/internal/snapshot"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Record is one benchmark run as stored on disk.
type Record struct {
	Variant  string        `json:"variant"`
	Scenario int           `json:"scenario"`
	Repeat   int           `json:"repeat"`
	Error    string        `json:"error,omitempty"`
	Visible  bool          `json:"visible"` // the recording contains the root causes
	Result   *agent.Result `json:"result,omitempty"`
}

// Plan says what to run.
type Plan struct {
	Data, Out   string
	Variant     string // names the settings, so that several can share Out
	Scenarios   []int
	Repeats     int
	Investigate func(ctx context.Context, src telemetry.Sources) (*agent.Result, error)
	Progress    func(string)
}

func (r Record) path(out string) string {
	return filepath.Join(out, r.Variant, fmt.Sprintf("%s-r%d.json", scenarioName(r.Scenario), r.Repeat))
}

// Run fills in the missing runs. Runs that failed are tried again, finished
// ones never, so an interrupted benchmark can continue and a bad score cannot
// be rerolled by accident.
func Run(ctx context.Context, p Plan) error {
	if p.Variant == "" || p.Variant != filepath.Base(p.Variant) {
		return fmt.Errorf("variant %q must be a plain name", p.Variant)
	}
	for _, n := range p.Scenarios {
		for rep := 1; rep <= p.Repeats; rep++ {
			rec := Record{Variant: p.Variant, Scenario: n, Repeat: rep}
			if old, err := readRecord(rec.path(p.Out)); err == nil && old.Error == "" {
				continue
			} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			// A fresh snapshot each time, so memory is released between runs.
			src, err := snapshot.Open(SnapshotDir(p.Data, n))
			if err != nil {
				return fmt.Errorf("%s: %w (run bench fetch first)", scenarioName(n), err)
			}
			// An unreadable truth must show before money is spent. The agent gets
			// nothing of it.
			if _, err := readTruth(p.Data, n); err != nil {
				return err
			}
			res, runErr := p.Investigate(ctx, src)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			note := ""
			if runErr != nil {
				rec.Error, note = runErr.Error(), "failed: "+runErr.Error()
			} else {
				note = res.Diagnosis.Outcome
			}
			rec.Result = res // a failed run still cost something
			if rec.Visible, err = visible(ctx, p.Data, n, src); err != nil {
				return err
			}
			if err := writeRecord(rec, p.Out); err != nil {
				return err
			}
			if p.Progress != nil {
				p.Progress(fmt.Sprintf("%s run %d: %s", scenarioName(n), rep, note))
			}
			if errors.Is(runErr, llm.ErrLimit) {
				return fmt.Errorf("stopped, run the same command again later: %w", runErr)
			}
		}
	}
	return nil
}

func readTruth(data string, n int) (*Truth, error) {
	raw, err := os.ReadFile(TruthPath(data, n))
	if err != nil {
		return nil, err
	}
	t, err := ParseTruth(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", scenarioName(n), err)
	}
	return t, nil
}

func visible(ctx context.Context, data string, n int, src telemetry.Sources) (bool, error) {
	t, err := readTruth(data, n)
	if err != nil {
		return false, err
	}
	var recorded []telemetry.Entity
	add := func(e telemetry.Entity) {
		recorded = append(recorded, e, telemetry.Entity{Namespace: e.Namespace, Kind: "Namespace", Name: e.Namespace})
	}
	if src.Objects != nil {
		objs, err := src.Objects.Objects(ctx, telemetry.ObjectQuery{})
		if err != nil {
			return false, err
		}
		for _, o := range objs {
			add(o.Entity)
		}
	}
	if src.Events != nil {
		evs, err := src.Events.Events(ctx, telemetry.EventQuery{Window: src.Window})
		if err != nil {
			return false, err
		}
		for _, e := range evs {
			add(e.Object)
		}
	}
	return t.Visible(recorded), nil
}

func writeRecord(r Record, out string) error {
	data, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	p := r.path(out)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

func readRecord(path string) (*Record, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-chosen
	if err != nil {
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &r, nil
}

// Line sums up one variant on one split.
type Line struct {
	Variant, Split       string
	Scenarios, Runs      int
	Score, Low, High     float64 // mean and its 95% interval
	FoundAll             float64 // share of runs that named every cause
	Accused              float64 // share of runs that named something innocent
	NoAnswer             float64
	Errors               int
	Cost, Turns, Minutes float64 // means for each run
	CostKnown            bool
	Visible              int     // scenarios whose cause was recorded
	VisibleScore         float64 // mean score of those
	measured             int     // runs with a known cost
	perScenario          map[int][]float64
	visible              map[int][]float64
}

// Detail is the score of one run.
type Detail struct {
	Record
	Score Score
}

// Report scores all runs in a directory.
func Report(data, out string) ([]Line, []Detail, error) {
	paths, err := filepath.Glob(filepath.Join(out, "*", "Scenario-*-r*.json"))
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(paths)
	lines := map[string]*Line{}
	var details []Detail
	for _, p := range paths {
		r, err := readRecord(p)
		if err != nil {
			return nil, nil, err
		}
		truth, err := readTruth(data, r.Scenario)
		if err != nil {
			return nil, nil, err
		}
		split := "held-out"
		if DevSplit[r.Scenario] {
			split = "dev"
		}
		l := lines[r.Variant+"/"+split]
		if l == nil {
			l = &Line{Variant: r.Variant, Split: split, CostKnown: true, perScenario: map[int][]float64{}, visible: map[int][]float64{}}
			lines[r.Variant+"/"+split] = l
		}
		var named []telemetry.Entity
		if r.Error == "" && r.Result != nil {
			for _, c := range r.Result.Diagnosis.Causes {
				e, err := telemetry.ParseEntity(c.Entity)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: %w", p, err)
				}
				named = append(named, e)
			}
		} else {
			l.Errors++
		}
		if r.Result != nil {
			l.measured++
			l.Cost += r.Result.CostUSD
			l.Turns += float64(r.Result.Turns)
			l.Minutes += r.Result.Seconds / 60
			l.CostKnown = l.CostKnown && r.Result.CostKnown
		} else {
			l.CostKnown = false
		}
		s := truth.Score(named) // a failed run named nothing and scores 0
		details = append(details, Detail{*r, s})
		l.Runs++
		l.perScenario[r.Scenario] = append(l.perScenario[r.Scenario], s.Value)
		if r.Visible {
			l.visible[r.Scenario] = append(l.visible[r.Scenario], s.Value)
		}
		if s.FoundAll {
			l.FoundAll++
		}
		if len(s.False) > 0 {
			l.Accused++
		}
		if s.NoAnswer && r.Error == "" {
			l.NoAnswer++
		}
	}
	keys := make([]string, 0, len(lines))
	for k := range lines {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	table := make([]Line, 0, len(keys))
	for _, k := range keys {
		l := lines[k]
		n := float64(l.Runs)
		for _, v := range []*float64{&l.FoundAll, &l.Accused, &l.NoAnswer} {
			*v /= n
		}
		if ok := float64(l.measured); ok > 0 {
			l.Cost, l.Turns, l.Minutes = l.Cost/ok, l.Turns/ok, l.Minutes/ok
		}
		l.Scenarios = len(l.perScenario)
		l.Score, l.Low, l.High = interval(l.perScenario)
		if l.Visible = len(l.visible); l.Visible > 0 {
			l.VisibleScore, _, _ = interval(l.visible)
		}
		table = append(table, *l)
	}
	return table, details, nil
}

// interval averages repeats within a scenario, then scenarios. The interval is
// a bootstrap over scenarios, because repeats of one are not independent.
func interval(per map[int][]float64) (score, low, high float64) {
	ids := make([]int, 0, len(per))
	for id := range per {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	means := make([]float64, 0, len(ids))
	for _, id := range ids {
		means = append(means, avg(per[id]))
	}
	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- repeatable on purpose
	draws := make([]float64, 10000)
	pick := make([]float64, len(means))
	for i := range draws {
		for j := range pick {
			pick[j] = means[rng.IntN(len(means))]
		}
		draws[i] = avg(pick)
	}
	sort.Float64s(draws)
	return avg(means), draws[250], draws[9749]
}

func avg(v []float64) float64 {
	s := 0.0
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

// Markdown renders a report.
func Markdown(lines []Line, details []Detail) string {
	var b strings.Builder
	b.WriteString("| Variant | Split | Scenarios | Runs | Score (95% interval) | Score where the cause was recorded | Found every cause | Named an innocent | No answer | Failed runs | Turns | Minutes | Cost per run |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	pct := func(v float64) string { return fmt.Sprintf("%.0f%%", 100*v) }
	for _, l := range lines {
		seen := "none"
		if l.Visible > 0 {
			seen = fmt.Sprintf("%s of %d scenarios", pct(l.VisibleScore), l.Visible)
		}
		cost := "unknown"
		if l.CostKnown {
			cost = fmt.Sprintf("$%.2f", l.Cost)
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %s (%s to %s) | %s | %s | %s | %s | %d | %.0f | %.1f | %s |\n",
			l.Variant, l.Split, l.Scenarios, l.Runs, pct(l.Score), pct(l.Low), pct(l.High), seen, pct(l.FoundAll), pct(l.Accused), pct(l.NoAnswer), l.Errors, l.Turns, l.Minutes, cost)
	}
	b.WriteString("\n| Variant | Scenario | Run | Score | Answer |\n|---|---|---|---|---|\n")
	for _, d := range details {
		why := strings.Join(d.Score.Explanation, "; ")
		if d.Error != "" {
			why = "failed: " + d.Error
		} else if why == "" {
			why = "insufficient evidence"
		}
		if !d.Visible {
			why += " (the recording lacks the cause)"
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %.2f | %s |\n", d.Variant, d.Scenario, d.Repeat, d.Score.Value, strings.ReplaceAll(why, "|", "/"))
	}
	return b.String()
}
