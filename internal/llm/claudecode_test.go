package llm

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMain lets the test binary stand in for the claude command.
func TestMain(m *testing.M) {
	if mode := os.Getenv("FAKE_CLAUDE"); mode != "" {
		if err := fakeClaude(mode); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

type withKey struct{ headers map[string]string }

func (k withKey) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for h, v := range k.headers {
		r.Header.Set(h, v)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func fakeClaude(mode string) error {
	if mode == "garbage" { // and it does not end by itself
		fmt.Println("this is not JSON")
		time.Sleep(time.Minute)
	}
	if mode == "crash" {
		return fmt.Errorf("not signed in")
	}
	if os.Getenv("CLAUDECODE") != "" {
		return fmt.Errorf("the outer session leaked in")
	}
	var file string
	for i, a := range os.Args {
		if a == "--mcp-config" {
			file = os.Args[i+1]
		}
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var conf struct {
		Servers map[string]struct {
			URL     string
			Headers map[string]string
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &conf); err != nil {
		return err
	}
	srv := conf.Servers[mcpName]
	resp, err := http.Get(srv.URL)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("without the key: %v %w", resp, err)
	}
	ctx := context.Background()
	s, err := mcp.NewClient(&mcp.Implementation{Name: "fake"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL, HTTPClient: &http.Client{Transport: withKey{srv.Headers}}}, nil)
	if err != nil {
		return err
	}
	turn := 0
	for in := bufio.NewScanner(os.Stdin); in.Scan(); {
		turn++
		if mode == "limit" {
			fmt.Println(`{"type":"rate_limit_event","rate_limit_info":{"status":"rejected"}}`)
			fmt.Println(`{"type":"result","subtype":"success","is_error":true,"result":"come back later"}`)
			continue
		}
		fmt.Printf(`{"type":"assistant","message":{"id":"m%d","model":"claude-opus-5-6","usage":{"input_tokens":100,"output_tokens":1}}}`+"\n", turn)
		got := make([]string, 2)
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() {
				r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "look", Arguments: map[string]any{"at": fmt.Sprint(i)}})
				if err != nil {
					got[i] = err.Error()
					return
				}
				got[i] = r.Content[0].(*mcp.TextContent).Text
			})
		}
		wg.Wait()
		fmt.Printf(`{"type":"result","subtype":"success","result":%q,"total_cost_usd":%d,"modelUsage":{"claude-opus-5-6":{"inputTokens":%d,"outputTokens":%d}}}`+"\n",
			strings.Join(got, "|"), turn, 100*turn, 50*turn)
	}
	return nil
}

func fake(t *testing.T, mode string) (context.Context, Chat) {
	t.Helper()
	old := claudeBinary
	claudeBinary = os.Args[0]
	t.Cleanup(func() { claudeBinary = old })
	t.Setenv("FAKE_CLAUDE", mode)
	t.Setenv("CLAUDECODE", "1")
	p, err := Open("claude-code:claude-opus-5-6", Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	c := p.Chat("s", weather)
	t.Cleanup(func() {
		cancel()
		if cc := c.(*codeChat); cc.stdin != nil {
			<-cc.gone
		}
	})
	return ctx, c
}

func results(r Reply, text string) []ToolResult {
	var out []ToolResult
	for _, c := range r.Calls {
		out = append(out, ToolResult{ID: c.ID, Text: text})
	}
	return out
}

func TestClaudeCode(t *testing.T) {
	ctx, c := fake(t, "ok")
	r, err := c.Send(ctx, Turn{Text: "go"})
	if err != nil || len(r.Calls) != 2 || r.Calls[0].Name != "look" || !strings.Contains(string(r.Calls[0].Input), `"at"`) || r.Usage.Input != 100 {
		t.Fatalf("reply = %+v, %v; want both calls at once", r, err)
	}
	first := r.CostUSD
	r, err = c.Send(ctx, Turn{Results: results(r, "saw"), Text: "hurry"})
	if err != nil || strings.Count(r.Text, "saw") != 2 || strings.Count(r.Text, "hurry") != 1 {
		t.Fatalf("reply = %+v, %v", r, err)
	}
	if first+r.CostUSD != 1 || r.Usage.Output != 49 {
		t.Errorf("cost %v then %v, usage %+v; want the confirmed totals in the end", first, r.CostUSD, r.Usage)
	}
	// A second message in the same conversation, then a final answer.
	if r, err = c.Send(ctx, Turn{Text: "again"}); err != nil || len(r.Calls) != 2 {
		t.Fatalf("reply = %+v, %v", r, err)
	}
	if r, err = c.(Deliverer).Deliver(ctx, results(r, "Accepted.")); err != nil || r.Text != "Accepted.|Accepted." {
		t.Errorf("delivery = %+v, %v", r, err)
	}
}

func TestClaudeCodeFailures(t *testing.T) {
	for mode, want := range map[string]string{"limit": ErrLimit.Error(), "crash": "not signed in", "garbage": "unexpected output"} {
		t.Run(mode, func(t *testing.T) {
			ctx, c := fake(t, mode)
			if _, err := c.Send(ctx, Turn{Text: "go"}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want %q", err, want)
			}
		})
	}
}
