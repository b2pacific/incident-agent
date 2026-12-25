package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Record wraps a provider and writes every reply as a line of JSON, so that a
// run can be replayed without a model.
func Record(p Provider, w io.Writer) Provider {
	return &recorder{Provider: p, enc: json.NewEncoder(w)}
}

type recorder struct {
	Provider
	mu    sync.Mutex
	enc   *json.Encoder
	chats int
}

type recorded struct {
	Chat  int   `json:"chat"`
	Reply Reply `json:"reply"`
}

func (r *recorder) Chat(system string, tools []ToolSpec) Chat {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.chats++
	c := &recordChat{r, r.chats, r.Provider.Chat(system, tools)}
	if d, ok := c.next.(Deliverer); ok {
		return struct {
			Chat
			Deliverer
		}{c, d}
	}
	return c
}

type recordChat struct {
	r    *recorder
	id   int
	next Chat
}

func (c *recordChat) Send(ctx context.Context, t Turn) (Reply, error) {
	rep, err := c.next.Send(ctx, t)
	if err != nil {
		return rep, err
	}
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	if err := c.r.enc.Encode(recorded{c.id, rep}); err != nil {
		return rep, fmt.Errorf("record reply: %w", err)
	}
	return rep, nil
}

// Replay reads a recording. Chats must be started in the recorded order.
func Replay(r io.Reader) (Provider, error) {
	p := &replayer{chats: map[int][]Reply{}}
	for d := json.NewDecoder(r); ; {
		var x recorded
		if err := d.Decode(&x); errors.Is(err, io.EOF) {
			return p, nil
		} else if err != nil {
			return nil, fmt.Errorf("read recording: %w", err)
		}
		p.chats[x.Chat] = append(p.chats[x.Chat], x.Reply)
	}
}

type replayer struct {
	mu    sync.Mutex
	chats map[int][]Reply
	n     int
}

func (p *replayer) Name() string { return "replay" }

func (p *replayer) Chat(string, []ToolSpec) Chat {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.n++
	return &replayChat{left: p.chats[p.n]}
}

type replayChat struct{ left []Reply }

func (c *replayChat) Send(context.Context, Turn) (Reply, error) {
	if len(c.left) == 0 {
		return Reply{}, errors.New("the recording has no more replies")
	}
	r := c.left[0]
	c.left = c.left[1:]
	return r, nil
}
