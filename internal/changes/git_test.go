package changes

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/b2pacific/incident-agent/internal/telemetry"
)

func TestCommitsAndPatch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Ann", "-c", "user.email=ann@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_COMMITTER_DATE=2026-01-15T10:05:00Z", "GIT_AUTHOR_DATE=2026-01-15T10:05:00Z")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	run("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "cart prod ü.env"), []byte("DB_POOL_SIZE=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-qm", "Cut the cart pool")

	g, err := Open([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 15, 10, 5, 0, 0, time.UTC)
	cs, err := g.Commits(context.Background(), telemetry.Window{Start: at.Add(-time.Hour), End: at.Add(time.Hour)})
	if err != nil || len(cs) != 1 || cs[0].Subject != "Cut the cart pool" || len(cs[0].Files) != 1 || cs[0].Files[0] != "cart prod ü.env" || !cs[0].Time.Equal(at) {
		t.Fatalf("commits = %+v, %v", cs, err)
	}
	p, err := g.Patch(context.Background(), "config", cs[0].Hash)
	if err != nil || !strings.Contains(p, "+DB_POOL_SIZE=2") {
		t.Errorf("patch = %q, %v", p, err)
	}
	for _, bad := range [][2]string{{"other", cs[0].Hash}, {"config", "--output=/tmp/x"}, {"config", "HEAD"}} {
		if _, err := g.Patch(context.Background(), bad[0], bad[1]); err == nil {
			t.Errorf("Patch(%v) succeeded", bad)
		}
	}
}

func TestOpenNeedsARepository(t *testing.T) {
	if _, err := Open([]string{t.TempDir()}); err == nil {
		t.Error("a plain directory was accepted")
	}
}
