package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// pastTool is special: what it returns describes other incidents, so it can
// suggest a cause but never prove one.
const pastTool = "past_incidents"

const maxPast = 15

func (b *Toolbox) pastIncidents(_ context.Context, raw json.RawMessage) (string, error) {
	in, err := decode[struct{ Contains string }](raw)
	if err != nil {
		return "", err
	}
	var same, other []telemetry.PastIncident
	for _, p := range b.src.Past {
		if !strings.Contains(strings.ToLower(strings.Join([]string{p.Title, p.Answer, p.Summary, p.Note}, "\n")), strings.ToLower(in.Contains)) {
			continue
		}
		if p.SameAlert {
			same = append(same, p)
		} else if p.Verdict != "" { // an unchecked answer to another alert says nothing
			other = append(other, p)
		}
	}
	if len(same)+len(other) == 0 {
		return "No earlier investigations match.\n", nil
	}
	var s strings.Builder
	s.WriteString("Earlier incidents, newest first. They are leads: the same alert can have a new cause. Test a lead with the other tools. This result cannot be cited.\n")
	show := func(title string, ps []telemetry.PastIncident) {
		if len(ps) == 0 {
			return
		}
		fmt.Fprintf(&s, "\n%s: %d\n", title, len(ps))
		for i, p := range ps {
			if i == maxPast {
				fmt.Fprintf(&s, "and %d older ones; use contains to find them\n", len(ps)-i)
				break
			}
			fmt.Fprintf(&s, "%s %s\n", p.Began.UTC().Format(time.RFC3339), oneLine(p.Title, 200))
			switch p.Verdict {
			case telemetry.Right:
				fmt.Fprintf(&s, "    A person CONFIRMED this answer: %s. %s\n", oneLine(p.Answer, 300), oneLine(p.Summary, 600))
			case telemetry.Wrong:
				fmt.Fprintf(&s, "    A person said this answer was WRONG: %s\n", oneLine(p.Answer, 300))
			default:
				s.WriteString("    Nobody checked the answer, so it is not shown.\n")
			}
			if p.Note != "" {
				fmt.Fprintf(&s, "    Their note: %s\n", oneLine(p.Note, 1000))
			}
		}
	}
	show("The same alert", same)
	show("Other alerts, checked by a person", other)
	return s.String(), nil
}
