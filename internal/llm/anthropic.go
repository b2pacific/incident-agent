package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
)

type claude struct {
	client anthropic.Client
	model  string
	effort string
}

// newAnthropic takes credentials from the environment or an ant login, as the
// SDK does by default.
func newAnthropic(model string, o Options) Provider {
	if o.Effort == "" {
		o.Effort = "medium"
	}
	return &claude{client: anthropic.NewClient(), model: model, effort: o.Effort}
}

func (c *claude) Name() string { return "anthropic:" + c.model }

func (c *claude) Chat(system string, tools []ToolSpec) Chat {
	p := anthropic.BetaMessageNewParams{
		Model:     c.model,
		MaxTokens: 32000,
		System:    []anthropic.BetaTextBlockParam{{Text: system}},
		// Caches the growing conversation, which an agent resends every turn.
		CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
		OutputConfig: anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffort(c.effort)},
		// Incident data mentions exploits and attacks. If a safety classifier
		// declines a request, another model answers it inside the same call.
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
	}
	for _, t := range tools {
		required, _ := t.Schema["required"].([]string)
		p.Tools = append(p.Tools, anthropic.BetaToolUnionParam{OfTool: &anthropic.BetaToolParam{
			Name: t.Name, Description: anthropic.String(t.Description),
			InputSchema: anthropic.BetaToolInputSchemaParam{
				Properties: t.Schema["properties"], Required: required,
				ExtraFields: map[string]any{"additionalProperties": false},
			},
		}})
	}
	return &claudeChat{client: c.client, params: p}
}

// claudeChat only ever appends to its history: Claude's thinking blocks are
// valid only in the exact conversation that produced them.
type claudeChat struct {
	client anthropic.Client
	params anthropic.BetaMessageNewParams
}

var errBroken = errors.New("the answer broke off")

// retryWait is shortened by tests.
var retryWait = 2 * time.Second

// receive reads one answer. An error after the answer began is errBroken.
func (c *claudeChat) receive(ctx context.Context) (anthropic.BetaMessage, error) {
	stream := c.client.Beta.Messages.NewStreaming(ctx, c.params)
	var msg anthropic.BetaMessage
	began := false
	for stream.Next() {
		began = true
		if err := msg.Accumulate(stream.Current()); err != nil {
			return msg, errors.Join(fmt.Errorf("read model stream: %w", err), stream.Close())
		}
	}
	err := errors.Join(stream.Err(), stream.Close())
	if began && (err != nil || msg.StopReason == "") {
		err = errors.Join(errBroken, err)
	}
	return msg, err
}

func (c *claudeChat) Send(ctx context.Context, t Turn) (Reply, error) {
	var blocks []anthropic.BetaContentBlockParamUnion
	for _, r := range t.Results {
		blocks = append(blocks, anthropic.NewBetaToolResultBlock(r.ID, r.Text, r.IsError))
	}
	if t.Text != "" {
		blocks = append(blocks, anthropic.NewBetaTextBlock(t.Text))
	}
	c.params.Messages = append(c.params.Messages, anthropic.NewBetaUserMessage(blocks...))

	msg, err := c.receive(ctx)
	// The SDK retries requests, but not an answer that breaks off. Starting
	// over costs one turn; giving up would cost the whole investigation.
	for try := 1; try < 3 && errors.Is(err, errBroken) && ctx.Err() == nil; try++ {
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(try) * retryWait):
			msg, err = c.receive(ctx)
		}
	}
	if err != nil {
		var api *anthropic.Error
		if errors.As(err, &api) && api.StatusCode == 401 {
			return Reply{}, fmt.Errorf("claude rejected the credentials; run `ant auth login` or set ANTHROPIC_API_KEY: %w", err)
		}
		return Reply{}, fmt.Errorf("claude: %w", err)
	}
	u := Usage{Input: msg.Usage.InputTokens, CacheWrite: msg.Usage.CacheCreationInputTokens, CacheRead: msg.Usage.CacheReadInputTokens, Output: msg.Usage.OutputTokens}
	r := Reply{Model: msg.Model, Usage: u, CostUSD: Cost(msg.Model, u)}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return r, fmt.Errorf("%w (%s)", ErrRefused, msg.StopDetails.Category)
	case anthropic.BetaStopReasonModelContextWindowExceeded:
		return r, errors.New("the conversation no longer fits the model's context window")
	}
	c.params.Messages = append(c.params.Messages, msg.ToParam())
	for _, b := range msg.Content {
		switch v := b.AsAny().(type) {
		case anthropic.BetaTextBlock:
			r.Text += v.Text
		case anthropic.BetaToolUseBlock:
			r.Calls = append(r.Calls, ToolCall{ID: v.ID, Name: v.Name, Input: json.RawMessage(v.JSON.Input.Raw())})
		}
	}
	r.Truncated = msg.StopReason != anthropic.BetaStopReasonToolUse && msg.StopReason != anthropic.BetaStopReasonEndTurn
	return r, nil
}
