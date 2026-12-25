package profile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/pprof"
	"strings"
	"testing"

	"github.com/google/pprof/profile"
)

func TestSummariseFindsTheHotFunction(t *testing.T) {
	loc := func(id uint64, name string) *profile.Location {
		return &profile.Location{ID: id, Line: []profile.Line{{Function: &profile.Function{ID: id, Name: name}}}}
	}
	serve, handle, slow, fast := loc(1, "net/http.serve"), loc(2, "shop.handle"), loc(3, "shop.slowRegex"), loc(4, "shop.fast")
	p := &profile.Profile{DurationNanos: 1e9, SampleType: []*profile.ValueType{{Type: "samples", Unit: "count"}, {Type: "cpu", Unit: "nanoseconds"}},
		Sample: []*profile.Sample{
			{Value: []int64{9, 9e8}, Location: []*profile.Location{slow, handle, serve}},
			{Value: []int64{1, 1e8}, Location: []*profile.Location{fast, handle, serve}},
		}}
	got := Summarise(p, "cart cpu", 5)
	for _, want := range []string{"1.00 CPU cores", "90.0%      900ms  shop.slowRegex", "100.0%         1s  shop.handle", "shop.handle -> shop.slowRegex"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
}

func TestTopReadsARealEndpoint(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	s := Source{Endpoints: map[string]string{"cart": srv.URL}}
	got, err := s.Top(context.Background(), "cart", "goroutine", 5)
	if err != nil || !strings.Contains(got, "Profile of cart goroutine") {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range [][2]string{{"nope", "cpu"}, {"cart", "../../etc"}} {
		if _, err := s.Top(context.Background(), bad[0], bad[1], 5); err == nil {
			t.Errorf("Top(%v) succeeded", bad)
		}
	}
}
