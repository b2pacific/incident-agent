package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/b2pacific/incident-agent/internal/llm"
	"github.com/b2pacific/incident-agent/internal/telemetry"
	"github.com/b2pacific/incident-agent/internal/tools"
)

// Config sets the limits of an investigation. Zero values select defaults.
type Config struct {
	MaxTurns     int     // investigator turns, default 40
	Strict       bool    // fail if the model of the skeptic fails, instead of keeping an unchecked diagnosis
	SkepticTurns int     // skeptic turns, default 25
	MaxCostUSD   float64 // for the whole run; 0 means no limit
	NoSkeptic    bool    // skip the second opinion
	// Progress, if set, hears about each step. It must not block.
	Progress func(Step)
}

// Step is one thing an agent did.
type Step struct {
	At     time.Time       `json:"at"`
	By     string          `json:"by"`
	Turn   int             `json:"turn"`
	Action string          `json:"action"`
	Input  json.RawMessage `json:"input,omitempty"`
	Result string          `json:"result"` // an evidence ID, "error", or a short note
}

// Result is a finished investigation with everything needed to audit it.
type Result struct {
	Incident  string           `json:"incident"`
	Question  string           `json:"question,omitempty"`
	Model     string           `json:"model"`
	Skeptic   string           `json:"skeptic,omitempty"`
	Started   time.Time        `json:"started"`
	Seconds   float64          `json:"seconds"`
	Diagnosis Diagnosis        `json:"diagnosis"`
	Evidence  []tools.Evidence `json:"evidence"`
	Steps     []Step           `json:"steps"`
	Usage     llm.Usage        `json:"usage"`
	CostUSD   float64          `json:"cost_usd"`
	CostKnown bool             `json:"cost_known"`
	Turns     int              `json:"turns"`
	Revised   bool             `json:"revised"` // the skeptic caused a second attempt
	Notes     []string         `json:"notes,omitempty"`
}

// By names used in the ledger and in steps.
const (
	byInvestigator = "investigator"
	bySkeptic      = "skeptic"
)

type run struct {
	cfg    Config
	box    *tools.Toolbox
	ledger *tools.Ledger
	res    *Result
	// marker starts every notice from this program. Tool results cannot forge
	// it, because it is random.
	marker string
}

// prompt adds how to recognise a notice. Some providers can only pass one on
// inside a tool result, where the model would rightly distrust it.
func (r *run) prompt(base string) string {
	return base + "\n\nYour number of turns is limited. Text that starts with " + r.marker + " is a notice from the program that runs you. Follow it, wherever it appears."
}

var (
	errBudget = errors.New("the cost limit was reached")
	errTurns  = errors.New("it ran out of turns")
)

// Investigate looks for the cause of an incident. question may add what the
// person on call already knows. An error means the run itself failed; a run
// that finds nothing returns a Result with the outcome Insufficient.
func Investigate(ctx context.Context, investigator, skeptic llm.Provider, src telemetry.Sources, question string, cfg Config) (*Result, error) {
	if cfg.MaxTurns <= 0 {
		cfg.MaxTurns = 40
	}
	if cfg.SkepticTurns <= 0 {
		cfg.SkepticTurns = 25
	}
	ledger := &tools.Ledger{}
	box, err := tools.New(ctx, src, ledger)
	if err != nil {
		return nil, err
	}
	r := &run{cfg: cfg, box: box, ledger: ledger, marker: "[notice " + rand.Text()[:8] + "]", res: &Result{
		Incident: src.Name, Question: question, Model: investigator.Name(), Started: time.Now().UTC(), CostKnown: true,
	}}
	if !cfg.NoSkeptic {
		r.res.Skeptic = skeptic.Name()
	}
	ctx, cancel := context.WithCancel(ctx) // ends what a provider keeps running
	defer cancel()
	for _, d := range box.Down() { // so that a wrong address is noticed at once
		r.step(Step{By: "program", Action: "read", Result: "error: " + d})
	}
	err = r.investigate(ctx, investigator, skeptic)
	if down := box.Down(); len(down) > 0 {
		r.res.Notes = append(r.res.Notes, "Some sources could not be read, so evidence may be missing: "+strings.Join(down, "; "))
	}
	r.res.Seconds = time.Since(r.res.Started).Seconds()
	r.res.Evidence = ledger.All()
	return r.res, err
}

func (r *run) investigate(ctx context.Context, investigator, skeptic llm.Provider) error {
	src := r.box.Sources()
	task := fmt.Sprintf("Incident: %s. Data covers %s to %s (UTC). %s",
		src.Name, src.Window.Start.Format(time.RFC3339), src.Window.End.Format(time.RFC3339), r.box.Timing())
	if r.res.Question != "" {
		task += "\n\nFrom the person on call:\n" + r.res.Question
	}
	inv := &worker{run: r, by: byInvestigator, turns: r.cfg.MaxTurns, submit: submitDiagnosis,
		chat: investigator.Chat(r.prompt(investigatorPrompt), r.specs(submitDiagnosis, "Give your final answer. Every quote is checked against the evidence.", diagnosisSchema))}

	d, err := r.attempt(ctx, inv, task)
	if err != nil || d == nil {
		return r.giveUp(err)
	}
	r.res.Diagnosis = *d
	if d.Outcome != Found || r.cfg.NoSkeptic {
		return nil
	}
	verdicts, err := r.challenge(ctx, skeptic, *d)
	if err != nil {
		return r.unchecked(err)
	}
	if objections := against(verdicts); objections != "" {
		// One chance to answer. The investigator may defend, change or withdraw.
		r.res.Revised = true
		inv.turns = max(6, r.cfg.MaxTurns/3)
		second, err := r.attempt(ctx, inv, "A second investigator checked your diagnosis and objected:\n\n"+objections+
			"\nTheir evidence is in the same ledger; read it with read_evidence. Weigh the objections on their merits and check anything that is in doubt. Then call submit_diagnosis again: defend the diagnosis with better evidence, change it, or withdraw it with outcome "+Insufficient+".")
		if err != nil && !errors.Is(err, errBudget) {
			return err
		}
		if second != nil && err == nil {
			r.res.Diagnosis = *second
			if second.Outcome != Found {
				return nil
			}
			final, err := r.challenge(ctx, skeptic, *second)
			if err != nil {
				if err := r.unchecked(err); err != nil {
					return err
				}
				// Nobody overturned the first ruling, so what it refuted stays refuted.
				final = slices.DeleteFunc(verdicts, func(v Verdict) bool { return v.Ruling != Refuted })
			}
			verdicts = final
		}
	}
	gate(&r.res.Diagnosis, verdicts)
	return nil
}

// gate applies the final verdicts. A refuted cause is never reported, and an
// unproven one never with high confidence.
func gate(d *Diagnosis, verdicts []Verdict) {
	by := map[string]Verdict{}
	for _, v := range verdicts {
		by[v.Entity] = v
	}
	var kept []Cause
	for _, c := range d.Causes {
		v, ok := by[c.Entity]
		if ok {
			c.Verdict = &v
		}
		if ok && v.Ruling == Refuted {
			d.Rejected = append(d.Rejected, c)
			continue
		}
		if !ok || v.Ruling == Unproven {
			c.Confidence = "low"
		}
		kept = append(kept, c)
	}
	d.Causes = kept
	if len(kept) == 0 {
		d.Outcome = Insufficient
		d.Summary = "No cause survived checking. The best candidate was refuted: " + d.Rejected[0].Entity + ". " + d.Rejected[0].Verdict.Reason
	}
}

// unchecked keeps a diagnosis whose second opinion could not be completed, but
// lowers the confidence and says why.
func (r *run) unchecked(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		r.cfg.Strict && !errors.Is(err, errTurns) && !errors.Is(err, errBudget) {
		return err
	}
	r.res.Notes = append(r.res.Notes, "The diagnosis was not checked by the skeptic: "+err.Error())
	for i := range r.res.Diagnosis.Causes {
		r.res.Diagnosis.Causes[i].Confidence = "low"
	}
	return nil
}

func (r *run) giveUp(err error) error {
	if err != nil && !errors.Is(err, errBudget) {
		return err
	}
	why := "The investigator ran out of turns before it could prove a cause."
	if err != nil {
		why = "The investigation stopped because " + err.Error() + "."
	}
	r.res.Diagnosis = Diagnosis{Outcome: Insufficient, Summary: why, NextSteps: []string{"Read the evidence that was collected, or run again with a higher limit."}}
	return nil
}

// attempt lets the investigator work until its diagnosis passes the checks. It
// returns nil when the turns run out.
func (r *run) attempt(ctx context.Context, w *worker, text string) (*Diagnosis, error) {
	var d Diagnosis
	ok, err := w.work(ctx, text, func(in json.RawMessage) ([]string, error) {
		d = Diagnosis{}
		if err := decodeStrict(in, &d); err != nil {
			return []string{"invalid input: " + err.Error()}, nil
		}
		return check(ctx, &d, r.box, r.ledger)
	})
	if !ok {
		return nil, err
	}
	return &d, err
}

func (r *run) challenge(ctx context.Context, p llm.Provider, d Diagnosis) ([]Verdict, error) {
	data, err := json.MarshalIndent(schema{"summary": d.Summary, "causes": d.Causes, "propagation": d.Propagation, "ruled_out": d.RuledOut}, "", "  ")
	if err != nil {
		return nil, err
	}
	w := &worker{run: r, by: bySkeptic, turns: r.cfg.SkepticTurns, submit: submitVerdict,
		chat: p.Chat(r.prompt(skepticPrompt), r.specs(submitVerdict, "Give your ruling on each cause.", verdictSchema))}
	var out struct {
		Verdicts []Verdict `json:"verdicts"`
	}
	ok, err := w.work(ctx, fmt.Sprintf("%s The diagnosis to test:\n\n%s\n\nRead the cited evidence with read_evidence, then look for yourself.", r.box.Timing(), data),
		func(in json.RawMessage) ([]string, error) {
			out.Verdicts = nil
			if err := decodeStrict(in, &out); err != nil {
				return []string{"invalid input: " + err.Error()}, nil
			}
			return checkVerdicts(out.Verdicts, d.Causes, r.ledger), nil
		})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errTurns
	}
	return out.Verdicts, nil
}

func against(vs []Verdict) string {
	var b strings.Builder
	for _, v := range vs {
		if v.Ruling == Upheld {
			continue
		}
		fmt.Fprintf(&b, "- %s: %s. %s\n", v.Entity, v.Ruling, v.Reason)
		for _, c := range v.Citations {
			fmt.Fprintf(&b, "  %s: %q\n", c.Evidence, c.Quote)
		}
	}
	return b.String()
}

func (r *run) specs(submit, desc string, s schema) []llm.ToolSpec {
	var out []llm.ToolSpec
	for _, t := range r.box.Tools() {
		out = append(out, llm.ToolSpec{Name: t.Name, Description: t.Description, Schema: t.Schema})
	}
	return append(out, llm.ToolSpec{Name: submit, Description: desc, Schema: s})
}

func (r *run) step(s Step) {
	s.At = time.Now().UTC()
	r.res.Steps = append(r.res.Steps, s)
	if r.cfg.Progress != nil {
		r.cfg.Progress(s)
	}
}

// worker is one model with tools and a tool that ends its work.
type worker struct {
	*run
	by     string
	chat   llm.Chat
	turns  int
	submit string
	turn   int
}

// maxParallel bounds concurrent tool calls, because each may scan large files
// or query a production system.
const maxParallel = 4

// work runs the loop until accept returns no problems for a submission. It
// reports false if the turns run out first.
func (w *worker) work(ctx context.Context, text string, accept func(json.RawMessage) ([]string, error)) (bool, error) {
	next := llm.Turn{Text: text}
	for left := w.turns; left > 0; left-- {
		if w.cfg.MaxCostUSD > 0 && w.res.CostUSD >= w.cfg.MaxCostUSD {
			return false, errBudget
		}
		w.turn++
		rep, err := w.chat.Send(ctx, next)
		w.res.Turns++
		w.account(rep)
		if err != nil {
			return false, err
		}
		next = llm.Turn{}
		switch {
		case rep.Truncated:
			// The API wants an answer for every call, even one it cut off.
			for _, c := range rep.Calls {
				next.Results = append(next.Results, llm.ToolResult{ID: c.ID, Name: c.Name, Text: "Not run: your reply was cut off.", IsError: true})
			}
			next.Text = "Your last reply was too long and was cut off. Be brief and make one call at a time."
			w.step(Step{By: w.by, Turn: w.turn, Action: "reply", Result: "cut off"})
		case len(rep.Calls) == 0:
			next.Text = "Continue the investigation with a tool call, or finish by calling " + w.submit + "."
			w.step(Step{By: w.by, Turn: w.turn, Action: "reply", Result: "no tool call"})
		default:
			done, results, err := w.answer(ctx, rep.Calls, accept, w.turns > 2*reserved && left <= reserved)
			if err != nil {
				return false, err
			}
			next.Results = results
			if done {
				// Close the call, so that the conversation can go on later.
				if d, ok := w.chat.(llm.Deliverer); ok {
					rep, err := d.Deliver(ctx, results)
					w.account(rep)
					if err != nil { // the answer stands, but nobody can be asked again
						w.chat = failed{err}
					}
				} else {
					w.chat = &pending{next: w.chat, results: results}
				}
				return true, ctx.Err()
			}
		}
		if left-1 <= 5 && left-1 > 0 {
			next.Text = strings.TrimSpace(next.Text + fmt.Sprintf("\n%s %d turns left. Call %s before they run out, even if the honest answer is that the evidence is not enough.", w.marker, left-1, w.submit))
		}
	}
	return false, nil
}

func (w *worker) account(rep llm.Reply) {
	w.res.Usage = w.res.Usage.Add(rep.Usage)
	w.res.CostUSD += rep.CostUSD
	if rep.Model != "" && !llm.Priced(rep.Model) {
		w.res.CostKnown = false
	}
}

type failed struct{ err error }

func (f failed) Send(context.Context, llm.Turn) (llm.Reply, error) { return llm.Reply{}, f.err }

// pending sends the results of the final calls together with the next message.
type pending struct {
	next    llm.Chat
	results []llm.ToolResult
}

func (p *pending) Send(ctx context.Context, t llm.Turn) (llm.Reply, error) {
	t.Results = append(p.results, t.Results...)
	p.results = nil
	return p.next.Send(ctx, t)
}

// reserved is how many turns at the end are kept for the answer, so that there
// is time to correct one that is returned.
const reserved = 3

// answer runs the calls of one turn. Results keep the order of the calls. When
// closing, only the final answer is taken.
func (w *worker) answer(ctx context.Context, calls []llm.ToolCall, accept func(json.RawMessage) ([]string, error), closing bool) (bool, []llm.ToolResult, error) {
	out := make([]llm.ToolResult, len(calls))
	record := make([]func() (string, bool), len(calls))
	var wg sync.WaitGroup
	slots := make(chan struct{}, maxParallel)
	for i, c := range calls {
		if c.Name == w.submit {
			continue
		}
		if closing {
			out[i] = llm.ToolResult{ID: c.ID, Name: c.Name, IsError: true, Text: w.marker + " Not run: the last turns are only for " + w.submit + ". Call it now."}
			w.step(Step{By: w.by, Turn: w.turn, Action: c.Name, Input: c.Input, Result: "not run: time to answer"})
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			record[i] = w.box.Start(ctx, w.by, c.Name, c.Input)
		})
	}
	wg.Wait()
	for i, c := range calls {
		if record[i] != nil {
			text, isErr := record[i]()
			out[i] = llm.ToolResult{ID: c.ID, Name: c.Name, Text: text, IsError: isErr}
			w.step(Step{By: w.by, Turn: w.turn, Action: c.Name, Input: c.Input, Result: outcome(text, isErr)})
		}
	}
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	done := false
	for i, c := range calls {
		if c.Name != w.submit {
			continue
		}
		if done {
			out[i] = llm.ToolResult{ID: c.ID, Name: c.Name, Text: "Ignored: an earlier submission was accepted.", IsError: true}
			continue
		}
		problems, err := accept(c.Input)
		if err != nil {
			return false, nil, err
		}
		if len(problems) == 0 {
			done = true
			out[i] = llm.ToolResult{ID: c.ID, Name: c.Name, Text: "Accepted."}
			w.step(Step{By: w.by, Turn: w.turn, Action: c.Name, Result: "accepted"})
			continue
		}
		out[i] = llm.ToolResult{ID: c.ID, Name: c.Name, IsError: true, Text: "Not accepted. Fix these problems and submit again:\n- " + strings.Join(problems, "\n- ")}
		w.step(Step{By: w.by, Turn: w.turn, Action: c.Name, Result: fmt.Sprintf("returned with %d problems: %s", len(problems), problems[0])})
	}
	return done, out, nil
}

func outcome(text string, isErr bool) string {
	if isErr {
		return "error: " + strings.TrimPrefix(text, "Error: ")
	}
	if id, _, ok := strings.Cut(strings.TrimPrefix(text, "[evidence "), "]"); ok {
		return id
	}
	return "ok"
}
