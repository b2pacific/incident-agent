// Package tools gives a model read-only access to telemetry. Every result is
// kept in a ledger, so that a diagnosis can cite it and code can check the
// citation.
package tools

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Evidence is one recorded tool result.
type Evidence struct {
	ID     string          `json:"id"`
	By     string          `json:"by"` // investigator or skeptic
	Tool   string          `json:"tool"`
	Input  json.RawMessage `json:"input"`
	Output string          `json:"output"`
	SHA256 string          `json:"sha256"`
	At     time.Time       `json:"at"`
}

// Ledger is an append-only list of evidence.
type Ledger struct {
	mu    sync.Mutex
	items []Evidence
}

// Add records a result and returns it with its ID.
func (l *Ledger) Add(by, tool string, input json.RawMessage, output string) Evidence {
	l.mu.Lock()
	defer l.mu.Unlock()
	sum := sha256.Sum256([]byte(output))
	e := Evidence{
		ID: fmt.Sprintf("E%d", len(l.items)+1), By: by, Tool: tool, Input: append(json.RawMessage(nil), input...),
		Output: output, SHA256: hex.EncodeToString(sum[:]), At: time.Now().UTC(),
	}
	l.items = append(l.items, e)
	return e
}

// Get finds evidence by ID.
func (l *Ledger) Get(id string) (Evidence, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.items {
		if strings.EqualFold(e.ID, strings.TrimSpace(id)) {
			return e, true
		}
	}
	return Evidence{}, false
}

// All returns a copy of the ledger.
func (l *Ledger) All() []Evidence {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Evidence(nil), l.items...)
}

// minQuote stops a citation such as "error", which would match almost anything.
const minQuote = 12

// CheckQuote verifies that quote appears in the evidence. White space and
// letter case are ignored; every other character must match.
func (l *Ledger) CheckQuote(id, quote string) error {
	e, ok := l.Get(id)
	if !ok {
		return fmt.Errorf("evidence %q does not exist", id)
	}
	if e.Tool == pastTool {
		return fmt.Errorf("%s describes earlier incidents and proves nothing about this one; cite evidence from this incident", e.ID)
	}
	q := normalise(quote)
	if len(q) < minQuote {
		return fmt.Errorf("quote %q is too short to identify anything; copy at least %d characters", quote, minQuote)
	}
	if !strings.Contains(normalise(e.Output), q) {
		return fmt.Errorf("quote %q does not appear in %s; copy the text exactly", quote, e.ID)
	}
	return nil
}

func normalise(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }
