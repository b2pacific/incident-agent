// Package llm talks to language models. A Chat owns its history, because each
// provider needs its own messages sent back unchanged.
package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ToolSpec describes a tool to the model.
type ToolSpec struct {
	Name, Description string
	Schema            map[string]any
}

// ToolCall is one call the model asks for.
type ToolCall struct {
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// ToolResult answers a ToolCall.
type ToolResult struct {
	ID, Name, Text string
	IsError        bool
}

// Turn is what the program says next: tool results, then text. Either may be
// empty, but not both.
type Turn struct {
	Results []ToolResult
	Text    string
}

// Usage counts tokens. Input excludes cached tokens.
type Usage struct {
	Input      int64 `json:"input"`
	CacheWrite int64 `json:"cache_write"`
	CacheRead  int64 `json:"cache_read"`
	Output     int64 `json:"output"`
}

// Add returns the sum of two usages.
func (u Usage) Add(v Usage) Usage {
	return Usage{u.Input + v.Input, u.CacheWrite + v.CacheWrite, u.CacheRead + v.CacheRead, u.Output + v.Output}
}

// Reply is one model response.
type Reply struct {
	Model string     `json:"model"`
	Text  string     `json:"text,omitempty"`
	Calls []ToolCall `json:"calls,omitempty"`
	// Truncated means the reply hit a length limit, so its calls are not usable.
	Truncated bool    `json:"truncated,omitempty"`
	Usage     Usage   `json:"usage"`
	CostUSD   float64 `json:"cost_usd"`
}

// Chat is one conversation. It is not safe for concurrent use.
type Chat interface {
	Send(ctx context.Context, t Turn) (Reply, error)
}

// Deliverer is a Chat that wants to hear at once that its last calls are
// answered, although nothing is asked of it for now.
type Deliverer interface {
	Deliver(ctx context.Context, results []ToolResult) (Reply, error)
}

// Provider starts conversations.
type Provider interface {
	Name() string
	Chat(system string, tools []ToolSpec) Chat
}

// ErrLimit means the allowance of the account is used up for now, so that
// further requests are pointless.
var ErrLimit = errors.New("the usage limit was reached")

// ErrRefused means the model declined to answer.
var ErrRefused = errors.New("the model declined the request")

// Open returns the provider named by a spec such as claude-opus-5-6,
// anthropic:claude-sonnet-5-6, claude-code:claude-opus-5-6 or
// ollama:qwen3:14b.
func Open(spec string, o Options) (Provider, error) {
	kind, model, ok := strings.Cut(spec, ":")
	if !ok {
		if !strings.HasPrefix(spec, "claude-") {
			return nil, fmt.Errorf("model %q: write anthropic:MODEL or ollama:MODEL", spec)
		}
		kind, model = "anthropic", spec
	}
	if model == "" {
		return nil, fmt.Errorf("model %q has no name", spec)
	}
	switch kind {
	case "anthropic":
		return newAnthropic(model, o), nil
	case "claude-code":
		return &claudeCode{model, o.Effort}, nil
	case "ollama":
		return newOllama(model, o), nil
	}
	return nil, fmt.Errorf("unknown model provider %q", kind)
}

// Options tune a provider. Zero values select defaults.
type Options struct {
	Effort     string // Claude only: low, medium, high, xhigh or max
	BaseURL    string // Ollama only
	ContextLen int    // Ollama only
}
