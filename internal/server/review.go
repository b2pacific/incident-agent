package server

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/redact"
	"github.com/b2pacific/incident-agent/internal/report"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

const maxNote = 2000

// review stores what a person says about an answer. A new review replaces the
// old one, and an empty verdict removes it.
func (s *Server) review(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "the form could not be read", http.StatusBadRequest)
		return
	}
	verdict, note := r.PostForm.Get("verdict"), strings.TrimSpace(redact.Text(r.PostForm.Get("note")))
	switch {
	case verdict != "" && verdict != telemetry.Right && verdict != telemetry.Wrong:
		http.Error(w, "verdict must be right, wrong or empty", http.StatusBadRequest)
		return
	case len(note) > maxNote:
		http.Error(w, fmt.Sprintf("the note is longer than %d bytes", maxNote), http.StatusBadRequest)
		return
	case verdict == "":
		note = ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	run, ok := s.runs[r.PathValue("id")]
	if !ok || run.State != done {
		http.NotFound(w, r)
		return
	}
	next := *run
	next.Verdict, next.Note = verdict, note
	if err := saveRun(s.cfg.Dir, &next); err != nil {
		s.cfg.Log.Error("save review", "id", run.ID, "err", err)
		http.Error(w, "could not store the review", http.StatusInternalServerError)
		return
	}
	run.Verdict, run.Note = verdict, note // only these: a worker may still read the others
	http.Redirect(w, r, "/investigations/"+run.ID, http.StatusSeeOther)
}

// past lists finished investigations that began before r, newest first.
func (s *Server) past(r *Run) []telemetry.PastIncident {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []telemetry.PastIncident
	for _, id := range slices.Sorted(maps.Keys(s.runs)) {
		o := s.runs[id]
		if o.ID == r.ID || o.State != done || o.First.After(r.First) {
			continue
		}
		out = append(out, telemetry.PastIncident{ID: o.ID, Title: o.Title, Began: o.First, Answer: o.Answer, Summary: o.Summary,
			Verdict: o.Verdict, Note: o.Note, SameAlert: o.Group == r.Group || overlap(o.Alerts, r.Alerts)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Began.After(out[j].Began) })
	return out
}

// overlap compares alert names together with the labels that say what they are
// about, because a name such as HighErrorRate can cover every service.
func overlap(a, b []string) bool {
	return slices.ContainsFunc(a, func(x string) bool { return slices.Contains(b, x) })
}

// before sums up earlier incidents with the same alert, for the person on call.
func before(past []telemetry.PastIncident) string {
	n, last, cause := 0, time.Time{}, ""
	for _, p := range past {
		if !p.SameAlert {
			continue
		}
		if n++; n == 1 {
			last = p.Began
		}
		if cause == "" && p.Verdict == telemetry.Right {
			cause = fmt.Sprintf(" Confirmed cause on %s: %s.", p.Began.UTC().Format("2 January"), p.Answer)
			if p.Note != "" {
				cause += " Note: " + strings.Join(strings.Fields(p.Note), " ")
			}
		}
	}
	if n == 0 {
		return ""
	}
	times := "once"
	if n > 1 {
		times = fmt.Sprintf("%d times", n)
	}
	return fmt.Sprintf("This alert was investigated %s before, last for %s.%s", times, last.UTC().Format("2 January 2006 15:04 UTC"), cause)
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	run, ok := s.runs[r.PathValue("id")] // a known ID is a safe path
	var c Run
	if ok {
		c = *run
	}
	s.mu.Unlock()
	if !ok || c.State != done {
		http.NotFound(w, r)
		return
	}
	var b bytes.Buffer
	res, err := loadResult(s.cfg.Dir, c.ID)
	if err == nil {
		err = report.Page(&b, res, report.Review{ID: c.ID, Verdict: c.Verdict, Note: c.Note, Before: before(s.past(&c)), MaxNote: maxNote})
	}
	if err != nil {
		s.cfg.Log.Error("show result", "id", c.ID, "err", err)
		http.Error(w, "could not read the result", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b.Bytes())
}
