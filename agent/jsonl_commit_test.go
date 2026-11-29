package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartpost/collector/vps"
	"github.com/ishizakahiroshi/heartpost/collector/vps/nginx"
)

const commitTestLines = `192.0.2.10 - - [21/Apr/2026:01:05:40 +0900] "GET /a HTTP/1.1" 200 12 "-" "synthetic-ua/1.0"
192.0.2.11 - - [21/Apr/2026:01:05:41 +0900] "GET /b HTTP/1.1" 404 0 "-" "synthetic-ua/1.0"
`

type reportSink struct {
	mu     sync.Mutex
	status int
	bodies [][]byte
}

func (s *reportSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies = append(s.bodies, body)
	status := s.status
	s.mu.Unlock()
	w.WriteHeader(status)
}

func (s *reportSink) setStatus(code int) { s.mu.Lock(); s.status = code; s.mu.Unlock() }

func (s *reportSink) lastNginxNewEvents(t *testing.T) int {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bodies) == 0 {
		t.Fatal("no report received")
	}
	var payload struct {
		Collectors map[string]struct {
			NewEvents int `json:"new_events"`
		} `json:"collectors"`
	}
	if err := json.Unmarshal(s.bodies[len(s.bodies)-1], &payload); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	return payload.Collectors["nginx"].NewEvents
}

func nginxCommitRun(t *testing.T, dir, endpoint string, dryRun bool) error {
	t.Helper()
	cfg := vps.Config{
		Paths: vps.PathConfig{NginxLog: filepath.Join(dir, "access.log"), DataDir: dir},
		Rules: vps.RulesConfig{NginxLogLines: 100},
	}
	opts := testOptions()
	opts.DryRun = dryRun
	opts.SendFailurePolicy = WarnFailure
	if !dryRun {
		opts.Targets = []Target{{Name: "fixture", Endpoint: endpoint, Timeout: time.Second}}
	}
	opts.Tasks = []Task{task("nginx", func(context.Context) (any, error) { return (&nginx.Collector{}).Collect(cfg) })}
	r, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return r.Run(context.Background())
}

// Log events are recorded as sent only after a report reached a target, so a
// failed delivery sends them again on the next run.
func TestLogEventsAreResentAfterFailedDelivery(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(commitTestLines), 0o644); err != nil {
		t.Fatal(err)
	}
	sink := &reportSink{status: http.StatusInternalServerError}
	server := httptest.NewServer(sink)
	defer server.Close()

	if err := nginxCommitRun(t, dir, server.URL, false); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if got := sink.lastNginxNewEvents(t); got != 2 {
		t.Fatalf("first report new_events = %d, want 2", got)
	}

	sink.setStatus(http.StatusOK)
	if err := nginxCommitRun(t, dir, server.URL, false); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if got := sink.lastNginxNewEvents(t); got != 2 {
		t.Fatalf("report after a failed delivery new_events = %d, want 2", got)
	}

	if err := nginxCommitRun(t, dir, server.URL, false); err != nil {
		t.Fatalf("third run: %v", err)
	}
	if got := sink.lastNginxNewEvents(t); got != 0 {
		t.Fatalf("report after a delivered one new_events = %d, want 0", got)
	}
}

// A dry run does not record events as sent.
func TestDryRunDoesNotRecordLogEvents(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(commitTestLines), 0o644); err != nil {
		t.Fatal(err)
	}
	sink := &reportSink{status: http.StatusOK}
	server := httptest.NewServer(sink)
	defer server.Close()

	if err := nginxCommitRun(t, dir, "", true); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if err := nginxCommitRun(t, dir, server.URL, false); err != nil {
		t.Fatalf("real run: %v", err)
	}
	if got := sink.lastNginxNewEvents(t); got != 2 {
		t.Fatalf("report after a dry run new_events = %d, want 2", got)
	}
}
