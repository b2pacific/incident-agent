// Package agent investigates an incident and defends its conclusion.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/b2pacific/incident-agent/internal/telemetry"
	"github.com/b2pacific/incident-agent/internal/tools"
)

// Outcomes of an investigation.
const (
	Found        = "root_cause_found"
	Insufficient = "insufficient_evidence"
)

// Citation ties a claim to text in the evidence ledger.
type Citation struct {
	Evidence string `json:"evidence"`
	Quote    string `json:"quote"`
}

// Claim is one checkable statement.
type Claim struct {
	Statement string     `json:"statement"`
	Citations []Citation `json:"citations"`
}

// Cause is one entity held responsible.
type Cause struct {
	Entity     string  `json:"entity"`
	Mechanism  string  `json:"mechanism"`
	Confidence string  `json:"confidence"`
	Claims     []Claim `json:"claims"`
	// Verdict is the skeptic's, and is empty if no skeptic ran.
	Verdict *Verdict `json:"verdict,omitempty"`
}

// RuledOut is a hypothesis that was considered and dropped.
type RuledOut struct {
	Hypothesis string `json:"hypothesis"`
	Reason     string `json:"reason"`
}

// Diagnosis is the answer of an investigation.
type Diagnosis struct {
	Outcome     string     `json:"outcome"`
	Summary     string     `json:"summary"`
	Causes      []Cause    `json:"causes"`
	Propagation []string   `json:"propagation"`
	RuledOut    []RuledOut `json:"ruled_out"`
	NextSteps   []string   `json:"next_steps"`
	// Rejected holds causes the skeptic did not let through.
	Rejected []Cause `json:"rejected,omitempty"`
}

// Verdict is the skeptic's judgement of one cause.
type Verdict struct {
	Entity    string     `json:"entity"`
	Ruling    string     `json:"ruling"`
	Reason    string     `json:"reason"`
	Citations []Citation `json:"citations"`
}

// Rulings a skeptic can give.
const (
	Upheld   = "upheld"
	Refuted  = "refuted"
	Unproven = "unproven"
)

type schema = map[string]any

func object(p schema, required ...string) schema {
	return schema{"type": "object", "properties": p, "required": required, "additionalProperties": false}
}
func array(items schema, d string) schema {
	return schema{"type": "array", "items": items, "description": d}
}
func str(d string, enum ...string) schema {
	s := schema{"type": "string", "description": d}
	if len(enum) > 0 {
		s["enum"] = enum
	}
	return s
}

var citation = object(schema{
	"evidence": str("Evidence ID, such as E3"),
	"quote":    str("Text copied exactly from that result, long enough to be specific"),
}, "evidence", "quote")

const submitDiagnosis = "submit_diagnosis"

var diagnosisSchema = object(schema{
	"outcome": str("Whether the evidence proves a cause", Found, Insufficient),
	"summary": str("Two or three plain sentences for the engineer on call"),
	"causes": array(object(schema{
		"entity":     str("The entity at fault, as namespace/Kind/name"),
		"mechanism":  str("How it caused the incident"),
		"confidence": str("How sure you are", "high", "medium", "low"),
		"claims": array(object(schema{
			"statement": str("One checkable statement"),
			"citations": array(citation, "Evidence for the statement"),
		}, "statement", "citations"), "The claims that together prove this cause"),
	}, "entity", "mechanism", "confidence", "claims"), "Independent causes only. Usually one. Empty if the evidence is insufficient"),
	"propagation": array(str("One step"), "How the fault reached the alerts, step by step"),
	"ruled_out":   array(object(schema{"hypothesis": str("What you considered"), "reason": str("Why the evidence is against it")}, "hypothesis", "reason"), "Other explanations you tested"),
	"next_steps":  array(str("One step"), "What to do now: how to mitigate, or which missing data would settle the question"),
}, "outcome", "summary", "causes", "propagation", "ruled_out", "next_steps")

const submitVerdict = "submit_verdict"

var verdictSchema = object(schema{
	"verdicts": array(object(schema{
		"entity":    str("The entity exactly as given to you"),
		"ruling":    str("Your ruling", Upheld, Refuted, Unproven),
		"reason":    str("The strongest argument for your ruling"),
		"citations": array(citation, "Evidence for the reason. Required to refute"),
	}, "entity", "ruling", "reason", "citations"), "One verdict for each cause"),
}, "verdicts")

func decodeStrict(in json.RawMessage, v any) error {
	d := json.NewDecoder(bytes.NewReader(in))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// check lists everything wrong with a diagnosis that code can decide without
// judgement. An empty list means every citation is real.
func check(ctx context.Context, d *Diagnosis, box *tools.Toolbox, l *tools.Ledger) ([]string, error) {
	var bad []string
	add := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }
	if strings.TrimSpace(d.Summary) == "" {
		add("summary is empty")
	}
	switch d.Outcome {
	case Insufficient:
		if len(d.Causes) > 0 {
			add("the outcome is %s but causes are listed; remove them, or change the outcome if you can prove one", Insufficient)
		}
		if len(d.NextSteps) == 0 {
			add("say in next_steps which data would settle the question")
		}
		return bad, nil
	case Found:
		if len(d.Causes) == 0 {
			add("the outcome is %s but no cause is listed", Found)
		}
	default:
		add("outcome %q is not allowed", d.Outcome)
	}
	seen := map[string]bool{}
	for i := range d.Causes {
		c := &d.Causes[i]
		c.Verdict = nil // only the skeptic may set this
		e, err := telemetry.ParseEntity(c.Entity)
		if err != nil {
			add("%v", err)
			continue
		}
		c.Entity = e.String()
		if seen[c.Entity] {
			add("%s is listed twice", c.Entity)
		}
		seen[c.Entity] = true
		ok, err := box.HasEntity(ctx, e)
		if err != nil {
			return nil, err
		}
		if !ok {
			add("%s does not exist; use list_objects to find the exact name", c.Entity)
		}
		if len(c.Claims) == 0 {
			add("%s has no claims", c.Entity)
		}
		for _, cl := range c.Claims {
			if len(cl.Citations) == 0 {
				add("%s: the claim %q has no citation", c.Entity, cl.Statement)
			}
			for _, x := range cl.Citations {
				if err := l.CheckQuote(x.Evidence, x.Quote); err != nil {
					add("%s: %v", c.Entity, err)
				}
			}
		}
	}
	d.Rejected = nil
	return bad, nil
}

func checkVerdicts(vs []Verdict, causes []Cause, l *tools.Ledger) []string {
	var bad []string
	by := map[string]int{}
	for i := range vs {
		v := &vs[i]
		if e, err := telemetry.ParseEntity(v.Entity); err == nil {
			v.Entity = e.String()
		}
		by[v.Entity]++
		switch v.Ruling {
		case Upheld, Unproven:
		case Refuted:
			if len(v.Citations) == 0 {
				bad = append(bad, v.Entity+": a refutation needs a citation; without one, rule it "+Unproven)
			}
		default:
			bad = append(bad, fmt.Sprintf("%s: ruling %q is not allowed", v.Entity, v.Ruling))
		}
		for _, x := range v.Citations {
			if err := l.CheckQuote(x.Evidence, x.Quote); err != nil {
				bad = append(bad, v.Entity+": "+err.Error())
			}
		}
	}
	for _, c := range causes {
		if by[c.Entity] != 1 {
			bad = append(bad, fmt.Sprintf("give exactly one verdict for %s", c.Entity))
		}
	}
	return bad
}
