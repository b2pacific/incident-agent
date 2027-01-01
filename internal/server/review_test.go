package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func sendReview(s http.Handler, id, verdict, note string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/investigations/"+id+"/review", strings.NewReader(url.Values{"verdict": {verdict}, "note": {note}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("me", token)
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestAReviewHelpsTheNextInvestigation(t *testing.T) {
	msgs := make(chan string, 4)
	slack := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		msgs <- string(b)
	}))
	defer slack.Close()
	jobs := make(chan Job, 4)
	dir := t.TempDir()
	cfg := Config{Dir: dir, SlackURL: slack.URL, Investigate: func(ctx context.Context, j Job) (*agent.Result, error) {
		jobs <- j
		return answer(ctx, j)
	}}
	s := start(t, cfg, true)
	_, id := post(t, s, firing)
	wait(t, s, id, done)
	if j := <-jobs; len(j.Past) != 0 {
		t.Errorf("the first run has a past: %v", j.Past)
	}
	if m := <-msgs; strings.Contains(m, "before, last") {
		t.Errorf("the first message = %s", m)
	}
	if w := sendReview(s, id, telemetry.Right, "pool <cut>, password=hunter22"); w.Code != http.StatusSeeOther {
		t.Fatalf("review = %d %s", w.Code, w.Body)
	}

	// After a restart, the same alert arrives in another group.
	s = start(t, cfg, true)
	later := strings.NewReplacer(`"g1"`, `"g2"`, "2026-01-15T10:07", "2026-01-20T10:07").Replace(firing)
	_, second := post(t, s, later)
	wait(t, s, second, done)
	j := <-jobs
	if len(j.Past) != 1 || !j.Past[0].SameAlert || j.Past[0].Verdict != telemetry.Right || j.Past[0].Summary != "Pool <cut>." || strings.Contains(j.Past[0].Note, "hunter22") {
		t.Errorf("past = %+v", j.Past)
	}
	if m := <-msgs; !strings.Contains(m, "investigated once before, last for 15 January 2026 10:07 UTC. Confirmed cause on 15 January: shop/ConfigMap/cart-config") || strings.Contains(m, "pool <cut>") {
		t.Errorf("message = %s", m)
	}
	for path, want := range map[string]string{
		"/investigations/" + id:     "Marked as <strong",
		"/investigations/" + second: "Confirmed cause on 15 January",
		"/metrics":                  `incident_agent_reviewed_answers{verdict="right"} 1`,
		"/":                         `<td class="answer-right">right</td>`,
	} {
		if w := do(s, "GET", path, "", token); w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("GET %s = %d, lacks %q", path, w.Code, want)
		}
	}
	// The first run must not see the second, which came later.
	s.mu.Lock()
	first := *s.runs[id]
	s.mu.Unlock()
	if p := s.past(&first); len(p) != 0 {
		t.Errorf("the past has later incidents: %v", p)
	}
	if w := sendReview(s, id, "", "ignored"); w.Code != http.StatusSeeOther {
		t.Errorf("remove = %d", w.Code)
	}
	if s.mu.Lock(); s.runs[id].Verdict != "" || s.runs[id].Note != "" {
		t.Error("the review is still there")
	}
	s.mu.Unlock()
}

func TestBadReviewsAreRefused(t *testing.T) {
	s := start(t, Config{}, true)
	_, id := post(t, s, firing)
	wait(t, s, id, done)
	for _, c := range []struct {
		name, id, verdict, note string
		header                  []string
		code                    int
	}{
		{"unknown verdict", id, "maybe", "", nil, 400},
		{"long note", id, "right", strings.Repeat("x", maxNote+1), nil, 400},
		{"unknown run", "nope", "right", "", nil, 404},
		{"another site", id, "right", "", []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{"another site, old browser", id, "right", "", []string{"Origin", "https://evil.example"}, 403},
		{"no password", id, "right", "", []string{"Authorization", ""}, 401},
		{"this site", id, "right", "", []string{"Sec-Fetch-Site", "same-origin"}, 303},
	} {
		if w := sendReview(s, c.id, c.verdict, c.note, c.header...); w.Code != c.code {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.code)
		}
	}
}

func TestTheSameAlertOnAnotherServiceIsNotTheSame(t *testing.T) {
	a := subject(map[string]string{"alertname": "HighErrorRate", "service": "cart", "pod": "cart-1"})
	if !overlap([]string{a}, []string{subject(map[string]string{"alertname": "HighErrorRate", "service": "cart", "pod": "cart-2"})}) {
		t.Error("another pod of the same service should match")
	}
	if overlap([]string{a}, []string{subject(map[string]string{"alertname": "HighErrorRate", "service": "ads"})}) || overlap(nil, nil) {
		t.Error("another service should not match")
	}
}
