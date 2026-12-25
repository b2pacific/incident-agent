package llm

import "strings"

// price is US dollars per million tokens.
type price struct{ in, write, read, out float64 }

// prices come from platform.claude.com/docs/en/about-claude/pricing, read on
// 2026-12-25. Cache writes are for the five-minute cache.
var prices = map[string]price{
	"claude-fable-5-2":  {8, 10, 0.20, 40},
	"claude-opus-5-6":   {4, 5, 0.20, 20},
	"claude-opus-5-5":   {4, 5, 0.20, 20},
	"claude-opus-5":     {5, 6.25, 0.50, 25},
	"claude-opus-4-8":   {5, 6.25, 0.50, 25},
	"claude-opus-4-7":   {5, 6.25, 0.50, 25},
	"claude-sonnet-5-6": {2, 2.50, 0.10, 10},
	"claude-sonnet-5-5": {2, 2.50, 0.10, 10},
	"claude-sonnet-5":   {2, 2.50, 0.20, 10},
	"claude-haiku-5-5":  {0.10, 0.125, 0.01, 0.50},
	"claude-haiku-4-5":  {1, 1.25, 0.10, 5},
}

// haikuLong applies to Haiku 5.5 requests with prompts over 100,000 tokens.
var haikuLong = price{0.50, 0.625, 0.05, 2.50}

// Priced reports whether the cost of a model is known.
func Priced(model string) bool { _, ok := lookup(model); return ok }

func lookup(model string) (price, bool) {
	for m := model; m != ""; {
		if p, ok := prices[m]; ok {
			return p, true
		}
		i := strings.LastIndexByte(m, '-') // drop a date suffix
		if i < 0 || len(m)-i != len("-20260101") {
			break
		}
		m = m[:i]
	}
	return price{}, false
}

// Cost is the list price of one request in US dollars, or 0 if unknown.
func Cost(model string, u Usage) float64 {
	p, ok := lookup(model)
	if !ok {
		return 0
	}
	if strings.HasPrefix(model, "claude-haiku-5-5") && u.Input+u.CacheRead+u.CacheWrite > 100_000 {
		p = haikuLong
	}
	return (float64(u.Input)*p.in + float64(u.CacheWrite)*p.write + float64(u.CacheRead)*p.read + float64(u.Output)*p.out) / 1e6
}
