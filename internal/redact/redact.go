// Package redact removes credentials from text before a model sees it.
package redact

import (
	"regexp"
	"strings"
)

const mask = "[REDACTED]"

// Omitted replaces a copy of the whole object that kubectl keeps in it.
const Omitted = "[omitted]"

type rule struct {
	re   *regexp.Regexp
	with string
}

// key is a name that announces a credential, up to the start of its value. In
// JSON inside JSON, the quotes have backslashes.
const key = `(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)s?\\*["']?\s*[:=]\s*`

var rules = []rule{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)`), mask},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`), mask},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`), mask},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{20,})`), mask},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}`), "$1 " + mask},
	{regexp.MustCompile(`(://[^\s:/@]*:)[^\s@/]+@`), "${1}" + mask + "@"},
	// A quoted value ends at its quote, so it may hold spaces and commas.
	{regexp.MustCompile(key + `\\+["'])[^"'\\\n]+`), "${1}" + mask},
	{regexp.MustCompile(key + `")(?:[^"\\\n]|\\.)+`), "${1}" + mask},
	{regexp.MustCompile(key + `')[^'\n]+`), "${1}" + mask},
	{regexp.MustCompile(key + `)[^\s"',;&}]{4,}`), "${1}" + mask},
}

// Text masks credentials in free text.
func Text(s string) string {
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.with)
	}
	return s
}

var sensitiveName = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|credential)`)

// sensitiveKey is stricter, because keys such as secretName only refer to one.
var sensitiveKey = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)s?$`)

// Manifest masks a Kubernetes object: all Secret data, and the values of
// environment variables and config keys that look like credentials.
func Manifest(obj map[string]any) {
	if k, ok := obj["kind"].(string); ok && strings.EqualFold(k, "Secret") {
		for _, f := range []string{"data", "stringData"} {
			if m, ok := obj[f].(map[string]any); ok {
				for k := range m {
					m[k] = mask
				}
			}
		}
	}
	walk(obj)
}

func walk(v any) {
	switch x := v.(type) {
	case map[string]any:
		if name, ok := x["name"].(string); ok && sensitiveName.MatchString(name) {
			if _, ok := x["value"].(string); ok {
				x["value"] = mask
			}
		}
		for k, c := range x {
			if s, ok := c.(string); ok {
				if strings.Contains(k, "last-applied-configuration") {
					x[k] = Omitted
				} else if s != "" && sensitiveKey.MatchString(k) {
					x[k] = mask
				} else {
					x[k] = Text(s)
				}
				continue
			}
			walk(c)
		}
	case []any:
		for i, c := range x {
			if s, ok := c.(string); ok {
				x[i] = Text(s)
				continue
			}
			walk(c)
		}
	}
}
