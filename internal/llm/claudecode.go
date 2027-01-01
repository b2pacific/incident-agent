package llm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// claudeCode runs a model through the Claude Code command line, with the
// sign-in that Claude Code already has. Claude Code runs its own loop and calls
// tools over MCP. Each call is held open and handed out as a Reply, so that the
// caller keeps control of the conversation as with any other provider.
type claudeCode struct{ model, effort string }

// claudeBinary is replaced by tests.
var claudeBinary = "claude"

func (p *claudeCode) Name() string { return "claude-code:" + p.model }

func (p *claudeCode) Chat(system string, tools []ToolSpec) Chat {
	return &codeChat{p: p, system: system, tools: tools, calls: make(chan heldCall), ends: make(chan turnEnd, 1), gone: make(chan struct{}),
		held: map[string]chan ToolResult{}, live: map[string]metered{}}
}

type heldCall struct {
	name   string
	input  json.RawMessage
	answer chan ToolResult
}

type turnEnd struct {
	text string
	err  error
}

type metered struct {
	usage Usage
	cost  float64
}

type codeChat struct {
	p      *claudeCode
	system string
	tools  []ToolSpec
	stdin  io.WriteCloser
	calls  chan heldCall
	ends   chan turnEnd
	gone   chan struct{} // closed when the process has ended
	fault  error         // why it ended; read after gone
	held   map[string]chan ToolResult
	n      int

	mu       sync.Mutex
	limited  bool // the plan has no allowance left
	model    string
	settled  metered            // confirmed at the end of a turn
	live     map[string]metered // messages since then
	reported metered
}

const mcpName = "incident"

// gather is how long to wait for more calls of the same turn.
const gather = 400 * time.Millisecond

// Send starts Claude Code on first use. The process lives until ctx, the one
// given to the first call, ends.
func (c *codeChat) Send(ctx context.Context, t Turn) (Reply, error) {
	if c.stdin == nil {
		if err := c.start(ctx); err != nil {
			return Reply{}, fmt.Errorf("claude code: %w", err)
		}
	}
	if n := len(t.Results); n > 0 {
		if t.Text != "" { // a turn in progress has no room for a user message
			t.Results[n-1].Text += "\n\n" + t.Text
		}
		c.answer(t.Results)
	} else if err := c.say(t.Text); err != nil {
		select {
		case <-c.gone: // the reason it ended says more than a broken pipe
			return Reply{}, c.fault
		case <-time.After(5 * time.Second):
			return Reply{}, fmt.Errorf("claude code: %w", err)
		}
	}
	var calls []ToolCall
	var quiet <-chan time.Time
	for {
		select {
		case h := <-c.calls:
			c.n++
			id := fmt.Sprintf("call_%d", c.n)
			c.held[id] = h.answer
			calls = append(calls, ToolCall{ID: id, Name: h.name, Input: h.input})
			quiet = time.After(gather)
		case <-quiet:
			return c.reply("", calls), nil
		case e := <-c.ends:
			return c.reply(e.text, calls), e.err
		case <-c.gone:
			return c.reply("", nil), c.fault
		case <-ctx.Done():
			return c.reply("", nil), ctx.Err()
		}
	}
}

// Deliver answers the last calls of a finished task and lets the turn end.
func (c *codeChat) Deliver(ctx context.Context, results []ToolResult) (Reply, error) {
	c.answer(results)
	limit := time.After(time.Minute)
	for {
		select {
		case h := <-c.calls:
			h.answer <- ToolResult{Text: "The answer was accepted. Stop here.", IsError: true}
		case e := <-c.ends:
			return c.reply(e.text, nil), e.err
		case <-c.gone:
			return c.reply("", nil), c.fault
		case <-limit:
			return c.reply("", nil), errors.New("claude code: did not finish its turn")
		case <-ctx.Done():
			return c.reply("", nil), ctx.Err()
		}
	}
}

func (c *codeChat) answer(rs []ToolResult) {
	for _, r := range rs {
		if ch := c.held[r.ID]; ch != nil {
			ch <- r // buffered
			delete(c.held, r.ID)
		}
	}
}

func (c *codeChat) say(text string) error {
	return json.NewEncoder(c.stdin).Encode(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": text}})
}

// reply reports what was used since the last reply.
func (c *codeChat) reply(text string, calls []ToolCall) Reply {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.settled
	for _, m := range c.live {
		now.usage, now.cost = now.usage.Add(m.usage), now.cost+m.cost
	}
	was := c.reported
	c.reported = now
	return Reply{Model: c.model, Text: text, Calls: calls, CostUSD: now.cost - was.cost, Usage: Usage{
		Input: now.usage.Input - was.usage.Input, CacheWrite: now.usage.CacheWrite - was.usage.CacheWrite,
		CacheRead: now.usage.CacheRead - was.usage.CacheRead, Output: now.usage.Output - was.usage.Output,
	}}
}

// serve offers the tools on a local port. Only the holder of the key gets in.
func (c *codeChat) serve(ctx context.Context) (addr, key string, stop func(), err error) {
	s := mcp.NewServer(&mcp.Implementation{Name: mcpName, Version: "1"}, nil)
	for _, t := range c.tools {
		s.AddTool(&mcp.Tool{Name: t.Name, Description: t.Description, InputSchema: t.Schema, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
			func(call context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				h := heldCall{t.Name, r.Params.Arguments, make(chan ToolResult, 1)}
				select {
				case c.calls <- h:
				case <-call.Done():
					return nil, call.Err()
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				select {
				case a := <-h.answer:
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: a.Text}}, IsError: a.IsError}, nil
				case <-call.Done():
					return nil, call.Err()
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
	}
	l, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	key = rand.Text()
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(l) }()
	return "http://" + l.Addr().String(), key, func() { _ = srv.Close() }, nil
}

func (c *codeChat) start(ctx context.Context) (err error) {
	// An empty directory, so that no project files or settings are picked up.
	dir, err := os.MkdirTemp("", "incident-agent-")
	if err != nil {
		return err
	}
	addr, key, stop, err := c.serve(ctx)
	if err != nil {
		return errors.Join(err, os.RemoveAll(dir))
	}
	clean := func() { stop(); _ = os.RemoveAll(dir) }
	defer func() {
		if err != nil {
			clean()
		}
	}()
	conf, err := json.Marshal(map[string]any{"mcpServers": map[string]any{mcpName: map[string]any{
		"type": "http", "url": addr, "headers": map[string]string{"Authorization": "Bearer " + key}}}})
	if err != nil {
		return err
	}
	file := filepath.Join(dir, "mcp.json") // a file, because others can see arguments
	if err := os.WriteFile(file, conf, 0o600); err != nil {
		return err
	}
	effort := c.p.effort
	if effort == "" {
		effort = "medium"
	}
	ctx, kill := context.WithCancel(ctx)
	defer func() {
		if err != nil {
			kill()
		}
	}()
	cmd := exec.CommandContext(ctx, claudeBinary, "--print", "--verbose", "--input-format", "stream-json", "--output-format", "stream-json", // #nosec G204 -- fixed program
		"--model", c.p.model, "--effort", effort, "--system-prompt", c.system,
		"--tools", "", "--allowedTools", "mcp__"+mcpName, "--strict-mcp-config", "--mcp-config", file,
		"--setting-sources", "", "--disable-slash-commands", "--no-session-persistence")
	cmd.Dir, cmd.Env = dir, codeEnv(os.Environ())
	cmd.WaitDelay = 5 * time.Second
	stderr := &tail{}
	cmd.Stderr = stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	c.stdin = in
	go func() {
		readErr := c.read(ctx, out)
		if readErr != nil { // it may still be running, and nobody reads its output now
			kill()
		}
		waitErr := cmd.Wait()
		kill()
		clean()
		c.fault = fmt.Errorf("claude code stopped: %w: %s", errors.Join(readErr, waitErr, errEnded), stderr)
		close(c.gone)
	}()
	return nil
}

var errEnded = errors.New("no more output")

// codeEnv drops what a surrounding Claude Code session sets, and keeps
// credentials and platform choices.
func codeEnv(env []string) []string {
	out := []string{"CLAUDE_CODE_DISABLE_AUTO_MEMORY=1", "CLAUDE_CODE_DISABLE_CLAUDE_MDS=1", "ENABLE_TOOL_SEARCH=false", "MCP_TOOL_TIMEOUT=3600000"}
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		inherited := k == "CLAUDECODE" || k == "CLAUDE_EFFORT" || k == "CLAUDE_PID" || k == "ENABLE_TOOL_SEARCH" || k == "MCP_TOOL_TIMEOUT" ||
			strings.HasPrefix(k, "CLAUDE_CODE_") && k != "CLAUDE_CODE_OAUTH_TOKEN" && !strings.HasPrefix(k, "CLAUDE_CODE_USE_") && !strings.HasPrefix(k, "CLAUDE_CODE_SKIP_")
		if !inherited {
			out = append(out, e)
		}
	}
	return out
}

type codeEvent struct {
	Type, Subtype string
	Message       struct {
		ID, Model string
		Usage     struct {
			Input      int64 `json:"input_tokens"`
			CacheWrite int64 `json:"cache_creation_input_tokens"`
			CacheRead  int64 `json:"cache_read_input_tokens"`
			Output     int64 `json:"output_tokens"`
		}
	}
	RateLimit  struct{ Status string } `json:"rate_limit_info"`
	Result     string
	IsError    bool    `json:"is_error"`
	StopReason string  `json:"stop_reason"`
	TotalCost  float64 `json:"total_cost_usd"`
	ModelUsage map[string]struct {
		InputTokens, OutputTokens, CacheReadInputTokens, CacheCreationInputTokens int64
	}
}

func (c *codeChat) read(ctx context.Context, r io.Reader) error {
	for br := bufio.NewReader(r); ; {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var typ struct{ Type string }
			if err := json.Unmarshal(line, &typ); err != nil {
				return fmt.Errorf("unexpected output: %w", err)
			}
			if typ.Type == "assistant" || typ.Type == "result" || typ.Type == "rate_limit_event" {
				var e codeEvent
				if err := json.Unmarshal(line, &e); err != nil {
					return fmt.Errorf("unexpected output: %w", err)
				}
				if end := c.note(e); end != nil {
					select {
					case c.ends <- *end:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
	}
}

var reLimit = regexp.MustCompile(`(?i)\b(hit your|usage|session|weekly) .{0,20}limit`)

// note updates the meters, and returns the end of a turn if e is one.
func (c *codeChat) note(e codeEvent) *turnEnd {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.Type == "rate_limit_event" {
		c.limited = e.RateLimit.Status == "rejected"
		return nil
	}
	if e.Type == "assistant" {
		if m := e.Message; Priced(m.Model) { // Claude Code also writes messages of its own
			c.model = m.Model
			u := Usage{m.Usage.Input, m.Usage.CacheWrite, m.Usage.CacheRead, m.Usage.Output}
			c.live[m.ID] = metered{u, Cost(m.Model, u)}
		}
		return nil
	}
	if len(e.ModelUsage) > 0 { // totals of the session so far
		c.settled = metered{cost: e.TotalCost}
		for _, u := range e.ModelUsage {
			c.settled.usage = c.settled.usage.Add(Usage{u.InputTokens, u.CacheCreationInputTokens, u.CacheReadInputTokens, u.OutputTokens})
		}
		clear(c.live)
	}
	end := &turnEnd{text: e.Result}
	switch {
	case e.StopReason == "refusal":
		end.err = ErrRefused
	case e.IsError && (c.limited || reLimit.MatchString(e.Result)):
		end.err = fmt.Errorf("claude code: %w: %s", ErrLimit, e.Result)
	case e.IsError || e.Subtype != "success":
		end.err = fmt.Errorf("claude code: %s: %s", e.Subtype, e.Result)
	}
	return end
}

// tail keeps the end of what a program wrote to its error output.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > 1000 {
		t.b = t.b[len(t.b)-1000:]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.b))
}
