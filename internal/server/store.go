package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/b2pacific/incident-agent/internal/agent"
	"github.com/b2pacific/incident-agent/internal/report"
)

func loadRuns(dir string) (map[string]*Run, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*", "run.json"))
	if err != nil {
		return nil, err
	}
	out := map[string]*Run{}
	for _, p := range paths {
		data, err := os.ReadFile(p) // #nosec G304 -- inside the state directory
		if err != nil {
			return nil, err
		}
		var r Run
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if r.ID != filepath.Base(filepath.Dir(p)) {
			return nil, fmt.Errorf("%s: the ID does not match the directory", p)
		}
		out[r.ID] = &r
	}
	return out, nil
}

func saveRun(dir string, r *Run) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeFile(dir, r.ID, "run.json", data)
}

// removeRun deletes only what this package writes, and the directory if nothing
// else is in it. run.json goes last, so that a failure can be tried again.
func removeRun(dir, id string) error {
	d := filepath.Join(dir, id)
	for _, name := range []string{"result.json", "report.html", "result.json.tmp", "report.html.tmp", "run.json.tmp", "run.json"} {
		if err := os.Remove(filepath.Join(d, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	_ = os.Remove(d) // stays if someone put a file there
	return nil
}

func saveResult(dir, id string, res *agent.Result) error {
	data, err := json.Marshal(res)
	if err != nil {
		return err
	}
	var page bytes.Buffer
	if err := report.HTML(&page, res); err != nil {
		return err
	}
	return errors.Join(writeFile(dir, id, "result.json", data), writeFile(dir, id, "report.html", page.Bytes()))
}

func loadResult(dir, id string) (*agent.Result, error) {
	data, err := readFile(dir, id, "result.json")
	if err != nil {
		return nil, err
	}
	var res agent.Result
	return &res, json.Unmarshal(data, &res)
}

// writeFile replaces a file in one step, so a crash cannot leave half of it.
func writeFile(dir, id, name string, data []byte) error {
	d := filepath.Join(dir, id)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(d, name+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(d, name))
}

func readFile(dir, id, name string) ([]byte, error) {
	return fs.ReadFile(os.DirFS(dir), id+"/"+name)
}

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// notify posts the answer. Quotes from the evidence stay out of the message,
// because a channel often has more readers than the logs have. So does the text
// of a failure, which can name internal addresses.
func (s *Server) notify(ctx context.Context, r *Run, res *agent.Result, before string, failure error) error {
	text, path, label := "*"+slackEscape.Replace(r.Title)+"*\n", "/investigations/"+r.ID, "Evidence and next steps"
	if failure != nil {
		text += "The investigation failed, so there is no answer for this alert."
		path, label = "/", "Reason"
	} else {
		text += slackEscape.Replace(report.Headline(res.Diagnosis)) + "\n" + slackEscape.Replace(res.Diagnosis.Summary)
	}
	if before != "" {
		text += "\n" + slackEscape.Replace(before)
	}
	if s.cfg.ExternalURL != "" {
		text += "\n<" + strings.TrimRight(s.cfg.ExternalURL, "/") + path + "|" + label + ">"
	}
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.SlackURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the Slack URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req) // #nosec G704 -- operator-configured address
	if err != nil {
		// The error text would contain the URL, which is a credential.
		return errors.New("could not reach Slack")
	}
	if err := resp.Body.Close(); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack answered %s", resp.Status)
	}
	return nil
}
