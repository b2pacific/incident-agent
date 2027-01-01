package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var weather = []ToolSpec{{Name: "look", Description: "Look.", Schema: map[string]any{
	"type": "object", "properties": map[string]any{"at": map[string]any{"type": "string"}}, "required": []string{"at"}, "additionalProperties": false,
}}}

// claudeServer answers with the given content blocks and stop reasons.
func claudeServer(t *testing.T, replies ...string) *[]map[string]any {
	t.Helper()
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		got = append(got, body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, replies[len(got)-1])
	}))
	t.Cleanup(srv.Close)
	t.Setenv("ANTHROPIC_BASE_URL", srv.URL)
	t.Setenv("ANTHROPIC_API_KEY", "test")
	return &got
}

func sse(events ...string) string {
	var b strings.Builder
	for _, e := range events {
		var h struct{ Type string }
		if err := json.Unmarshal([]byte(e), &h); err != nil {
			panic(err)
		}
		fmt.Fprintf(&b, "event: %s\ndata: %s\n\n", h.Type, e)
	}
	return b.String()
}

const start = `{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-6","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":100,"cache_creation_input_tokens":20,"cache_read_input_tokens":1000,"output_tokens":1}}}`

func stop(reason string) string {
	return `{"type":"message_delta","delta":{"stop_reason":"` + reason + `","stop_sequence":null},"usage":{"output_tokens":50}}`
}

func TestClaudeToolRoundTrip(t *testing.T) {
	got := claudeServer(t,
		sse(start,
			`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"SIG"}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"look","input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"at\":\"x\"}"}}`,
			`{"type":"content_block_stop","index":1}`, stop("tool_use"), `{"type":"message_stop"}`),
		sse(start, `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"done"}}`,
			`{"type":"content_block_stop","index":0}`, stop("end_turn"), `{"type":"message_stop"}`))
	p, err := Open("claude-opus-5-6", Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Chat("system text", weather)
	r, err := c.Send(context.Background(), Turn{Text: "go"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Calls) != 1 || r.Calls[0].Name != "look" || string(r.Calls[0].Input) != `{"at":"x"}` || r.Truncated {
		t.Fatalf("reply = %+v", r)
	}
	if want := (100*4 + 20*5 + 1000*0.2 + 50*20) / 1e6; math.Abs(r.CostUSD-want) > 1e-12 {
		t.Errorf("cost = %v, want %v", r.CostUSD, want)
	}
	r, err = c.Send(context.Background(), Turn{Results: []ToolResult{{ID: "t1", Text: "saw it"}}, Text: "nudge"})
	if err != nil || r.Text != "done" {
		t.Fatalf("reply = %+v, %v", r, err)
	}
	second, err := json.Marshal((*got)[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"signature":"SIG"`, `"tool_use_id":"t1"`, `"cache_control":{"type":"ephemeral"}`, `"fallbacks":"default"`, `"effort":"medium"`, `"additionalProperties":false`} {
		if !strings.Contains(string(second), want) {
			t.Errorf("request lacks %s: %s", want, second)
		}
	}
}

func TestClaudeRefusalAndTruncation(t *testing.T) {
	claudeServer(t, sse(start, stop("refusal"), `{"type":"message_stop"}`), sse(start, stop("max_tokens"), `{"type":"message_stop"}`))
	p, err := Open("anthropic:claude-opus-5-6", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Chat("s", nil).Send(context.Background(), Turn{Text: "go"}); !errors.Is(err, ErrRefused) {
		t.Errorf("err = %v, want refusal", err)
	}
	if r, err := p.Chat("s", nil).Send(context.Background(), Turn{Text: "go"}); err != nil || !r.Truncated {
		t.Errorf("reply = %+v, %v, want truncated", r, err)
	}
}

func TestOllama(t *testing.T) {
	var last map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last = nil
		if err := json.NewDecoder(r.Body).Decode(&last); err != nil {
			t.Error(err)
		}
		_, _ = io.WriteString(w, `{"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"look","arguments":{"at":"x"}}}]},"done_reason":"stop","prompt_eval_count":7,"eval_count":3}`)
	}))
	defer srv.Close()
	p, err := Open("ollama:qwen3:14b", Options{BaseURL: srv.URL, ContextLen: 8000})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Chat("the task", weather)
	r, err := c.Send(context.Background(), Turn{Text: "go"})
	if err != nil || len(r.Calls) != 1 || string(r.Calls[0].Input) != `{"at":"x"}` || r.Usage.Input != 7 {
		t.Fatalf("reply = %+v, %v", r, err)
	}
	for range 3 {
		if _, err := c.Send(context.Background(), Turn{Results: []ToolResult{{Name: "look", Text: strings.Repeat("log line ", 400)}}}); err != nil {
			t.Fatal(err)
		}
	}
	msgs := last["messages"].([]any)
	if first := msgs[0].(map[string]any)["content"]; first != "the task" {
		t.Errorf("the task was lost: %v", first)
	}
	b, err := json.Marshal(msgs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "[shortened") || !strings.HasSuffix(msgs[len(msgs)-1].(map[string]any)["content"].(string), "log line ") {
		t.Error("want old results shortened and the newest kept whole")
	}
}

func TestRecordThenReplay(t *testing.T) {
	var buf bytes.Buffer
	src := &replayer{chats: map[int][]Reply{1: {{Text: "a"}, {Text: "b"}}, 2: {{Text: "c"}}}}
	rec := Record(src, &buf)
	one, two := rec.Chat("", nil), rec.Chat("", nil)
	for _, c := range []Chat{one, two, one} {
		if _, err := c.Send(context.Background(), Turn{}); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Replay(&buf)
	if err != nil {
		t.Fatal(err)
	}
	c := p.Chat("", nil)
	for _, want := range []string{"a", "b"} {
		if r, err := c.Send(context.Background(), Turn{}); err != nil || r.Text != want {
			t.Errorf("got %q, %v, want %q", r.Text, err, want)
		}
	}
	if _, err := c.Send(context.Background(), Turn{}); err == nil {
		t.Error("an exhausted recording must fail")
	}
}

func TestCost(t *testing.T) {
	if got := Cost("claude-haiku-5-5", Usage{Input: 200_000}); got != 0.1 {
		t.Errorf("long Haiku prompt = %v, want 0.1", got)
	}
	if !Priced("claude-haiku-4-5-20251001") || Priced("qwen3:14b") {
		t.Error("wrong idea of which models have a price")
	}
}

func TestOpenRejectsUnknown(t *testing.T) {
	for _, s := range []string{"", "gpt", "ollama:", "foo:bar"} {
		if _, err := Open(s, Options{}); err == nil {
			t.Errorf("Open(%q) succeeded", s)
		}
	}
}

func TestClaudeStartsOverWhenAnAnswerBreaksOff(t *testing.T) {
	old := retryWait
	retryWait = time.Millisecond
	t.Cleanup(func() { retryWait = old })
	good := sse(start, `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"done"}}`, `{"type":"content_block_stop","index":0}`, stop("end_turn"), `{"type":"message_stop"}`)
	overloaded := sse(start, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)
	got := claudeServer(t, overloaded, sse(start), good, overloaded, overloaded, overloaded)
	p, err := Open("claude-opus-5-6", Options{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Chat("s", nil).Send(context.Background(), Turn{Text: "go"})
	if err != nil || r.Text != "done" || len(*got) != 3 || len((*got)[2]["messages"].([]any)) != 1 {
		t.Errorf("reply = %+v, %v after %d requests", r, err, len(*got))
	}
	if _, err := p.Chat("s", nil).Send(context.Background(), Turn{Text: "go"}); err == nil || !strings.Contains(err.Error(), "verloaded") || len(*got) != 6 {
		t.Errorf("err = %v after %d requests; want it to give up after three tries", err, len(*got))
	}
}
