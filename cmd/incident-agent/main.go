// Command incident-agent finds the root cause of an incident and proves it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

const usage = `incident-agent finds the root cause of a production incident and proves it.

Usage:
  incident-agent demo                       watch an investigation, no model or key needed
  incident-agent investigate -config FILE   investigate live systems
  incident-agent investigate -snapshot DIR  investigate a recorded incident
  incident-agent serve -config FILE         investigate alerts from Alertmanager
  incident-agent mcp -config FILE           offer the tools to another agent over MCP
  incident-agent tool -config FILE NAME JSON  run one tool by hand
  incident-agent bench fetch|run|report     measure the agent on ITBench-AA

Run a command with -h to see its flags.

Models: claude-opus-5-6 (default) needs ` + "`ant auth login`" + ` or ANTHROPIC_API_KEY.
claude-code:MODEL uses the sign-in of Claude Code, for your own use.
ollama:MODEL runs on your own machine.
`

// version is set when a release is built.
var version = "dev"

type command func(ctx context.Context, args []string, stdout, stderr io.Writer) error

var commands = map[string]command{
	"investigate": investigate,
	"demo":        demo,
	"tool":        tool,
	"serve":       serve,
	"mcp":         serveMCP,
	"bench":       benchmark,
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := dispatch(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "incident-agent:", err)
		os.Exit(1)
	}
}

func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, err := io.WriteString(stdout, usage)
		return err
	}
	c, ok := commands[args[0]]
	if !ok {
		return fmt.Errorf("unknown command %q; run incident-agent help", args[0])
	}
	return c(ctx, args[1:], stdout, stderr)
}
