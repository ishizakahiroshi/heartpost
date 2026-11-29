package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type oversizedFixture struct {
	NewEvents int      `json:"new_events"`
	Events    []string `json:"events"`
}

// A report must stay under the monitor's default body limit even when one
// collector returns huge log events: the liveness report and the other
// collectors' values must still arrive.
func TestCycleDropsEventsWhenReportExceedsLimit(t *testing.T) {
	for _, enc := range []Encoding{TypedIndented, SortedIndented, SortedCompact} {
		bodies := make(chan []byte, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			select {
			case bodies <- b:
			default:
			}
			w.WriteHeader(http.StatusOK)
		}))
		events := make([]string, 300)
		for i := range events {
			events[i] = strings.Repeat("x", 8*1024)
		}
		opts := testOptions()
		opts.DryRun = false
		opts.Encoding = enc
		opts.Targets = []Target{{Name: "fixture", Endpoint: server.URL, Timeout: time.Second}}
		opts.Tasks = []Task{
			task("disk", func(context.Context) (any, error) { return map[string]int{"used_pct": 42}, nil }),
			task("nginx", func(context.Context) (any, error) {
				return &oversizedFixture{NewEvents: len(events), Events: events}, nil
			}),
		}
		r, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Run(context.Background()); err != nil {
			t.Fatalf("encoding %d: run: %v", enc, err)
		}
		server.Close()
		var body []byte
		select {
		case body = <-bodies:
		default:
			t.Fatalf("encoding %d: nothing was sent", enc)
		}
		if len(body) > 1<<20 {
			t.Fatalf("encoding %d: report is %d bytes, want <= %d", enc, len(body), 1<<20)
		}
		var payload struct {
			AgentID    string                     `json:"agent_id"`
			Collectors map[string]json.RawMessage `json:"collectors"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("encoding %d: %v", enc, err)
		}
		if payload.AgentID != "example-agent" || !strings.Contains(string(payload.Collectors["disk"]), "42") {
			t.Fatalf("encoding %d: other collectors lost: %s", enc, payload.Collectors["disk"])
		}
		var nginx map[string]any
		if err := json.Unmarshal(payload.Collectors["nginx"], &nginx); err != nil {
			t.Fatalf("encoding %d: nginx: %v", enc, err)
		}
		if _, ok := nginx["events"]; ok {
			t.Fatalf("encoding %d: events still present", enc)
		}
		if nginx["new_events"] != float64(300) || nginx["events_dropped"] != float64(300) {
			t.Fatalf("encoding %d: nginx summary = %v", enc, nginx)
		}
	}
}

// When a collector without events is still too large, it is replaced by an
// error object so that the rest of the report is delivered.
func TestCycleReplacesOversizedCollectorWithError(t *testing.T) {
	bodies := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case bodies <- b:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	opts := testOptions()
	opts.DryRun = false
	opts.Targets = []Target{{Name: "fixture", Endpoint: server.URL, Timeout: time.Second}}
	opts.Tasks = []Task{
		task("disk", func(context.Context) (any, error) { return map[string]int{"used_pct": 42}, nil }),
		task("blob", func(context.Context) (any, error) { return map[string]string{"data": strings.Repeat("y", 2<<20)}, nil }),
	}
	r, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	if len(body) > 1<<20 {
		t.Fatalf("report is %d bytes", len(body))
	}
	var payload struct {
		Collectors map[string]map[string]any `json:"collectors"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Collectors["disk"]["used_pct"] != float64(42) {
		t.Fatalf("disk lost: %v", payload.Collectors["disk"])
	}
	if _, ok := payload.Collectors["blob"]["_error"]; !ok {
		t.Fatalf("blob not replaced by an error: keys=%d", len(payload.Collectors["blob"]))
	}
}
