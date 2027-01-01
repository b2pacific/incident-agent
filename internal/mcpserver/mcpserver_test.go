package mcpserver

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/incident-agent/internal/fixture"
	"github.com/b2pacific/incident-agent/internal/snapshot"
	"github.com/b2pacific/incident-agent/internal/tools"
)

func TestToolsOverMCP(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := fixture.Write(dir); err != nil {
		t.Fatal(err)
	}
	src, err := snapshot.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	box, err := tools.New(ctx, src, &tools.Ledger{})
	if err != nil {
		t.Fatal(err)
	}
	a, b := mcp.NewInMemoryTransports()
	if _, err := New(box, func(context.Context) (*tools.Toolbox, error) { return box, nil }, "test").Connect(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	c, err := mcp.NewClient(&mcp.Implementation{Name: "t"}, nil).Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	l, err := c.ListTools(ctx, nil)
	if err != nil || len(l.Tools) != len(box.Tools()) || !l.Tools[0].Annotations.ReadOnlyHint {
		t.Fatalf("tools = %+v, %v", l, err)
	}
	r, err := c.CallTool(ctx, &mcp.CallToolParams{Name: "object_changes"})
	if err != nil || r.IsError || !strings.Contains(r.Content[0].(*mcp.TextContent).Text, "DB_POOL_SIZE: 50 -> 2") {
		t.Errorf("result = %+v, %v", r, err)
	}
	r, err = c.CallTool(ctx, &mcp.CallToolParams{Name: "get_object", Arguments: map[string]any{"entity": "x"}})
	if err != nil || !r.IsError {
		t.Errorf("bad input: %+v, %v; want a tool error", r, err)
	}
}
