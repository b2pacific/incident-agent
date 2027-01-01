// Package report renders investigations for people.
package report

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/agent"
)

//go:embed *.gohtml
var files embed.FS

var page = template.Must(template.New("").Funcs(template.FuncMap{
	"cost": Cost, "duration": duration,
	"clock": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") },
}).ParseFS(files, "*.gohtml"))

// HTML writes a self-contained page.
func HTML(w io.Writer, r *agent.Result) error { return Page(w, r, Review{}) }

// Review is what people add to a report on the server. Without an ID there is
// no form.
type Review struct {
	ID, Verdict, Note string
	Before            string // earlier incidents with the same alert
	MaxNote           int
}

// Page is HTML with a form to say if the answer was right.
func Page(w io.Writer, r *agent.Result, v Review) error {
	return page.ExecuteTemplate(w, "report.gohtml", struct {
		*agent.Result
		Review Review
	}{r, v})
}

// Row is one line of the index page.
type Row struct {
	ID, Title, State, Answer string
	Started                  time.Time
	Error                    string
	Verdict                  string // from a person
}

// Index writes the list of investigations.
func Index(w io.Writer, rows []Row) error { return page.ExecuteTemplate(w, "index.gohtml", rows) }

// Cost renders what a run cost.
func Cost(r *agent.Result) string {
	if !r.CostKnown {
		return "no list price"
	}
	return fmt.Sprintf("$%.3f", r.CostUSD)
}

func duration(s float64) string {
	return (time.Duration(s*10) * (time.Second / 10)).String()
}

// Headline is a one-line answer.
func Headline(d agent.Diagnosis) string {
	if d.Outcome != agent.Found {
		return "Insufficient evidence"
	}
	names := make([]string, len(d.Causes))
	for i, c := range d.Causes {
		names[i] = c.Entity + " (" + c.Confidence + " confidence)"
	}
	return strings.Join(names, ", ")
}

// Markdown renders the report for a terminal, a ticket or a chat message.
func Markdown(r *agent.Result) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	d := r.Diagnosis
	p("# %s\n\n**%s**\n\n%s\n", r.Incident, Headline(d), d.Summary)
	for _, c := range d.Causes {
		p("\n## %s\n\n%s\n\n", c.Entity, c.Mechanism)
		for _, cl := range c.Claims {
			p("- %s\n", cl.Statement)
			for _, x := range cl.Citations {
				p("  - %s: `%s`\n", x.Evidence, inline(x.Quote))
			}
		}
		if c.Verdict != nil {
			p("\nSkeptic: **%s**. %s\n", c.Verdict.Ruling, c.Verdict.Reason)
		}
	}
	section := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		p("\n## %s\n\n", title)
		for i, s := range items {
			p("%d. %s\n", i+1, s)
		}
	}
	section("How it spread", d.Propagation)
	section("Next steps", d.NextSteps)
	if len(d.RuledOut)+len(d.Rejected) > 0 {
		p("\n## Ruled out\n\n")
		for _, x := range d.RuledOut {
			p("- %s: %s\n", x.Hypothesis, x.Reason)
		}
		for _, c := range d.Rejected {
			p("- %s, refuted by the skeptic: %s\n", c.Entity, c.Verdict.Reason)
		}
	}
	for _, n := range r.Notes {
		p("\n> %s\n", n)
	}
	p("\n---\n%s, skeptic %s. %d turns, %d tool results, %s, %s.\n", r.Model, orNone(r.Skeptic), r.Turns, len(r.Evidence), duration(r.Seconds), Cost(r))
	return b.String()
}

func inline(s string) string {
	return strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "`", "'")
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
