package bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Hub is where the dataset lives. Tests replace it.
var Hub = "https://huggingface.co"

const dataset = "ArtificialAnalysis/ITBench-AA"

// Scenarios are the numbers of the public scenarios. They have gaps.
var Scenarios = []int{
	1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
	26, 27, 29, 31, 33, 34, 35, 37, 38, 40, 80, 81, 83, 91, 102, 105,
}

// DevSplit was used while building the agent. All other scenarios are held
// out: their answers were not looked at, so they measure something.
var DevSplit = map[int]bool{1: true, 3: true, 26: true, 27: true, 35: true, 37: true, 40: true}

func scenarioName(n int) string { return fmt.Sprintf("Scenario-%d", n) }

// SnapshotDir is what the agent may read.
func SnapshotDir(data string, n int) string { return filepath.Join(data, "snapshots", scenarioName(n)) }

// TruthPath is kept outside the snapshot, so that no tool can reach it.
func TruthPath(data string, n int) string {
	return filepath.Join(data, "truth", scenarioName(n)+".yaml")
}

type remoteFile struct {
	Type, Path string
	Size       int64
}

var httpClient = &http.Client{Timeout: 30 * time.Minute}

func get(ctx context.Context, u string) (*http.Response, error) {
	var last error
	for try := range 4 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(try*try) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := httpClient.Do(req) // #nosec G704 -- fixed host
		if err != nil {
			last = err
			continue
		}
		if resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		last = errors.Join(fmt.Errorf("%s: %s", u, resp.Status), resp.Body.Close())
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			break
		}
	}
	return nil, last
}

var reNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func list(ctx context.Context, n int) ([]remoteFile, error) {
	u := Hub + "/api/datasets/" + dataset + "/tree/main/sre/" + scenarioName(n) + "?recursive=true"
	var out []remoteFile
	for u != "" {
		resp, err := get(ctx, u)
		if err != nil {
			return nil, err
		}
		var page []remoteFile
		err = json.NewDecoder(resp.Body).Decode(&page)
		if err := errors.Join(err, resp.Body.Close()); err != nil {
			return nil, err
		}
		out = append(out, page...)
		u = ""
		if m := reNext.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
			u = m[1]
		}
	}
	return out, nil
}

// Fetch downloads scenarios and skips files that are already complete. The
// metrics are more than half of the data and can be left out; the metric tools
// are then not offered.
func Fetch(ctx context.Context, data string, scenarios []int, metrics bool, log io.Writer) error {
	for _, n := range scenarios {
		files, err := list(ctx, n)
		if err != nil {
			return err
		}
		var jobs []func() error
		var size int64
		for _, f := range files {
			rel, ok := strings.CutPrefix(f.Path, "sre/"+scenarioName(n)+"/")
			if f.Type != "file" || !ok || !filepath.IsLocal(rel) {
				continue
			}
			to := filepath.Join(SnapshotDir(data, n), rel)
			switch {
			case rel == "ground_truth.yaml":
				to = TruthPath(data, n)
			case strings.HasPrefix(rel, "metrics/"):
				if !metrics {
					continue
				}
			case strings.HasPrefix(rel, "alerts/") || !strings.Contains(rel, "/") && strings.HasSuffix(rel, ".tsv"):
			default: // other files may hint at the answer
				continue
			}
			if st, err := os.Stat(to); err == nil && st.Size() == f.Size {
				continue
			}
			size += f.Size
			jobs = append(jobs, func() error { return download(ctx, f, to) })
		}
		if _, err := fmt.Fprintf(log, "%s: %d files, %.0f MB\n", scenarioName(n), len(jobs), float64(size)/1e6); err != nil {
			return err
		}
		if err := parallel(8, jobs); err != nil {
			return err
		}
	}
	return nil
}

func download(ctx context.Context, f remoteFile, to string) (err error) {
	parts := strings.Split(f.Path, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	resp, err := get(ctx, Hub+"/datasets/"+dataset+"/resolve/main/"+strings.Join(parts, "/"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
		return err
	}
	w, err := os.Create(to + ".part") // #nosec G304 -- checked to be local
	if err != nil {
		return err
	}
	n, err := io.Copy(w, resp.Body)
	if err := errors.Join(err, w.Close()); err != nil {
		return err
	}
	if n != f.Size {
		return fmt.Errorf("%s: got %d bytes, want %d", f.Path, n, f.Size)
	}
	return os.Rename(to+".part", to)
}

func parallel(n int, jobs []func() error) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var all error
	slots := make(chan struct{}, n)
	for _, j := range jobs {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if err := j(); err != nil {
				mu.Lock()
				all = errors.Join(all, err)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return all
}
