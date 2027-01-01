// Package changes reads recent commits from local clones.
package changes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

// Git implements telemetry.CommitSource over local clones.
type Git struct{ dirs map[string]string }

// Open names each repository by the last part of its path.
func Open(dirs []string) (*Git, error) {
	g := &Git{dirs: map[string]string{}}
	for _, d := range dirs {
		abs, err := filepath.Abs(d)
		if err != nil {
			return nil, err
		}
		name := filepath.Base(abs)
		if g.dirs[name] != "" {
			return nil, fmt.Errorf("two repositories are named %s", name)
		}
		if _, err := git(context.Background(), abs, "rev-parse", "--git-dir"); err != nil {
			return nil, err
		}
		g.dirs[name] = abs
	}
	return g, nil
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	// A repository's own settings must not run programs. The operator chose the
	// directory, so it may belong to another user, as mounted volumes often do.
	args = append([]string{"-C", dir, "-c", "safe.directory=*", "-c", "log.showSignature=false", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "--no-pager"}, args...)
	cmd := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- fixed program, checked arguments
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git in %s: %w: %s", dir, err, strings.TrimSpace(errOut.String()))
	}
	return out.String(), nil
}

// Commits implements telemetry.CommitSource, newest first.
func (g *Git) Commits(ctx context.Context, w telemetry.Window) ([]telemetry.Commit, error) {
	var out []telemetry.Commit
	for name, dir := range g.dirs {
		text, err := git(ctx, dir, "log", "--max-count=200", "--name-only", "--since="+w.Start.Format(time.RFC3339), "--until="+w.End.Format(time.RFC3339),
			"--format=%x1e%h%x1f%an%x1f%cI%x1f%s%x1f")
		if err != nil {
			return nil, err
		}
		for _, rec := range strings.Split(text, "\x1e")[1:] {
			f := strings.SplitN(rec, "\x1f", 5)
			if len(f) != 5 {
				return nil, fmt.Errorf("git in %s: unexpected log output", dir)
			}
			at, err := time.Parse(time.RFC3339, f[2])
			if err != nil {
				return nil, err
			}
			out = append(out, telemetry.Commit{Repo: name, Hash: f[0], Author: f[1], Time: at.UTC(), Subject: f[3], Files: strings.FieldsFunc(f[4], func(r rune) bool { return r == '\n' })})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

var reHash = regexp.MustCompile(`^[0-9a-f]{4,64}$`)

// Patch implements telemetry.CommitSource.
func (g *Git) Patch(ctx context.Context, repo, hash string) (string, error) {
	dir, ok := g.dirs[repo]
	if !ok {
		return "", fmt.Errorf("repository %q is not watched", repo)
	}
	if !reHash.MatchString(hash) {
		return "", errors.New("hash must be a hexadecimal commit hash")
	}
	return git(ctx, dir, "show", "--stat", "--patch", "--no-ext-diff", "--no-textconv", "--format=%h %an %cI%n%s%n%n%b", hash)
}
