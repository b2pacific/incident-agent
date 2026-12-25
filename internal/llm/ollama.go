package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ollama runs a model on the user's own hardware. The native API is used
// because the OpenAI-compatible one cannot set the context length, which
// defaults to far less than an investigation needs.
type ollama struct {
	base, model string
	ctxLen      int
}

func newOllama(model string, o Options) Provider {
	if o.BaseURL == "" {
		o.BaseURL = "http://127.0.0.1:11434"
	}
	if o.ContextLen == 0 {
		o.ContextLen = 32768
	}
	return &ollama{strings.TrimRight(o.BaseURL, "/"), model, o.ContextLen}
}

func (o *ollama) Name() string { return "ollama:" + o.model }

type ollamaMsg struct {
	Role      string       `json:"role"`
	Content   string       `json:"content"`
	Thinking  string       `json:"thinking,omitempty"`
	ToolCalls []ollamaCall `json:"tool_calls,omitempty"`
	ToolName  string       `json:"tool_name,omitempty"`
}

type ollamaCall struct {
	Function struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"function"`
}

type ollamaChat struct {
	o     *ollama
	tools []map[string]any
	msgs  []ollamaMsg
	calls int
}

func (o *ollama) Chat(system string, tools []ToolSpec) Chat {
	c := &ollamaChat{o: o, msgs: []ollamaMsg{{Role: "system", Content: system}}}
	for _, t := range tools {
		c.tools = append(c.tools, map[string]any{"type": "function", "function": map[string]any{
			"name": t.Name, "description": t.Description, "parameters": t.Schema,
		}})
	}
	return c
}

func (c *ollamaChat) Send(ctx context.Context, t Turn) (Reply, error) {
	for _, r := range t.Results {
		c.msgs = append(c.msgs, ollamaMsg{Role: "tool", Content: r.Text, ToolName: r.Name})
	}
	if t.Text != "" {
		c.msgs = append(c.msgs, ollamaMsg{Role: "user", Content: t.Text})
	}
	c.fit()
	body, err := json.Marshal(map[string]any{
		"model": c.o.model, "messages": c.msgs, "tools": c.tools, "stream": false, "keep_alive": "10m",
		"options": map[string]any{"num_ctx": c.o.ctxLen, "num_predict": 6000, "temperature": 0.2},
	})
	if err != nil {
		return Reply{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.o.base+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return Reply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req) // #nosec G704 -- operator-chosen address
	if err != nil {
		return Reply{}, fmt.Errorf("ollama: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err := errors.Join(err, resp.Body.Close()); err != nil {
		return Reply{}, fmt.Errorf("ollama: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return Reply{}, fmt.Errorf("ollama: %s: %s", resp.Status, bytes.TrimSpace(data))
	}
	var out struct {
		Message         ollamaMsg `json:"message"`
		DoneReason      string    `json:"done_reason"`
		PromptEvalCount int64     `json:"prompt_eval_count"`
		EvalCount       int64     `json:"eval_count"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return Reply{}, fmt.Errorf("ollama: %w", err)
	}
	c.msgs = append(c.msgs, out.Message)
	r := Reply{Model: c.o.model, Text: out.Message.Content, Truncated: out.DoneReason == "length", Usage: Usage{Input: out.PromptEvalCount, Output: out.EvalCount}}
	for _, k := range out.Message.ToolCalls {
		c.calls++
		r.Calls = append(r.Calls, ToolCall{ID: fmt.Sprintf("call_%d", c.calls), Name: k.Function.Name, Input: k.Function.Arguments})
	}
	return r, nil
}

// fit shortens old tool results when the conversation nears the context limit.
// Ollama would otherwise silently drop the oldest messages, including the task.
func (c *ollamaChat) fit() {
	const bytesPerToken = 3 // cautious for logs and identifiers
	limit := (c.o.ctxLen - 7000) * bytesPerToken
	size := 0
	for _, t := range c.tools {
		b, err := json.Marshal(t)
		if err == nil {
			size += len(b)
		}
	}
	for _, m := range c.msgs {
		size += len(m.Content) + len(m.Thinking)
	}
	for i := 0; i < len(c.msgs)-2 && size > limit; i++ {
		m := &c.msgs[i]
		size -= len(m.Thinking)
		m.Thinking = ""
		if m.Role == "tool" && len(m.Content) > 400 {
			size -= len(m.Content) - 400
			m.Content = strings.ToValidUTF8(m.Content[:330], "") + "\n[shortened; use read_evidence to see it again]"
		}
	}
}
