package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Timeout bounds collection only. A collector that runs past it is reported
// as an error, and the report itself is still sent.
func TestOnceSendsReportAfterCollectionTimeout(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	opts := testOptions()
	opts.DryRun = false
	opts.Timeout = 50 * time.Millisecond
	opts.Targets = []Target{{Name: "fixture", Endpoint: server.URL, Timeout: time.Second, StopOnCancel: true}}
	opts.Tasks = []Task{
		task("slow", func(ctx context.Context) (any, error) { <-ctx.Done(); return nil, ctx.Err() }),
		task("after", func(context.Context) (any, error) { return true, nil }),
	}
	r, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("reports sent = %d, want 1", hits.Load())
	}
}

// In Intervals mode Timeout applies to each cycle's collection, so the runner
// keeps reporting after Timeout has passed.
func TestIntervalsKeepRunningPastTimeout(t *testing.T) {
	var cycles atomic.Int32
	opts := testOptions()
	opts.Mode = Intervals
	opts.Timeout = 30 * time.Millisecond
	opts.UnknownInterval = 10 * time.Millisecond
	opts.Tasks = []Task{{Name: "tick", Group: "g", Collect: func(context.Context) (any, error) { cycles.Add(1); return true, nil }}}
	r, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case err := <-done:
		t.Fatalf("Run stopped by itself after Timeout: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	before := cycles.Load()
	time.Sleep(60 * time.Millisecond)
	if cycles.Load() <= before {
		t.Fatalf("no cycle after Timeout passed (cycles=%d)", cycles.Load())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run after cancel: %v", err)
	}
}
