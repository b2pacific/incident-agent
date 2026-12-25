// Package live reads telemetry from running systems. Everything here is
// read-only: HTTP GET requests, and get and list on Kubernetes.
package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Endpoint is an HTTP backend. Headers can carry credentials or a tenant.
type Endpoint struct {
	URL     string            `yaml:"url"`
	Headers map[string]string `yaml:"headers"`
}

var client = &http.Client{Timeout: 60 * time.Second}

var errNotFound = errors.New("404 not found")

// maxBody bounds one answer, so a broad query cannot exhaust memory.
const maxBody = 64 << 20

func (e Endpoint) get(ctx context.Context, path string, q url.Values, out any) error {
	data, err := e.fetch(ctx, path, q)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func (e Endpoint) fetch(ctx context.Context, path string, q url.Values) ([]byte, error) {
	u := strings.TrimRight(e.URL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range e.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req) // #nosec G704 -- operator-configured address
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err := errors.Join(err, resp.Body.Close()); err != nil {
		return nil, err
	}
	if len(data) > maxBody {
		return nil, fmt.Errorf("%s: the answer is larger than %d MB; narrow the query", path, maxBody>>20)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", path, errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		if len(data) > 500 {
			data = data[:500]
		}
		return nil, fmt.Errorf("%s: %s: %s", path, resp.Status, strings.TrimSpace(string(data)))
	}
	return data, nil
}
