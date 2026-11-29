package honeypot

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/ishizakahiroshi/heartpost/collector/optional"
	"github.com/ishizakahiroshi/heartpost/internal/eventcap"
)

func writeJSONL(t *testing.T, lines []string) (string, collector.Config) {
	t.Helper()
	dir := t.TempDir()
	jsonl := filepath.Join(dir, "logs", "honeypot.jsonl")
	if err := os.MkdirAll(filepath.Dir(jsonl), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsonl, []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	return jsonl, collector.Config{
		Paths:    collector.PathConfig{DataDir: dir},
		Rules:    collector.RulesConfig{HoneypotDays: 30},
		Honeypot: collector.HoneypotConfig{JSONLPath: jsonl},
	}
}

func record(t *testing.T, i int, body, path, query, ua string) string {
	t.Helper()
	b, err := json.Marshal(hpRecord{
		Schema: "honeypot.v1", TS: fmt.Sprintf("2999-04-29T10:%02d:%02d+09:00", (i/60)%60, i%60),
		IP: fmt.Sprintf("203.0.113.%d", i%250), Method: "POST", Path: path, Query: query,
		Trigger: "other", Headers: map[string]string{"user-agent": ua}, PostBody: body,
		DedupeKey: fmt.Sprintf("k%d", i),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// Large request bodies, paths and headers recorded by the honeypot must not
// make the collector result large enough for the monitor to reject the report.
func TestCollectBoundsResultSize(t *testing.T) {
	var lines []string
	for i := 0; i < 40; i++ {
		lines = append(lines, record(t, i, strings.Repeat("<", 8192), "/"+strings.Repeat("p", 8192), strings.Repeat("&", 8192), strings.Repeat(">", 8192)))
	}
	_, cfg := writeJSONL(t, lines)
	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > eventcap.EventsJSONBytes+8192 {
		t.Fatalf("honeypot result is %d bytes, want <= %d", len(raw), eventcap.EventsJSONBytes+8192)
	}
	var decoded struct {
		TotalHits     int `json:"total_hits"`
		EventsDropped int `json:"events_dropped"`
		Events        []struct {
			Path      string            `json:"path"`
			PostBody  string            `json:"post_body"`
			Headers   map[string]string `json:"headers"`
			Truncated bool              `json:"truncated"`
		} `json:"events"`
		RecentHits []json.RawMessage `json:"recent_hits"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.TotalHits != 40 || len(decoded.Events) == 0 || len(decoded.RecentHits) == 0 {
		t.Fatalf("total=%d events=%d recent=%d", decoded.TotalHits, len(decoded.Events), len(decoded.RecentHits))
	}
	if len(decoded.Events)+decoded.EventsDropped != 40 {
		t.Fatalf("events=%d dropped=%d, want sum 40", len(decoded.Events), decoded.EventsDropped)
	}
	for _, ev := range decoded.Events {
		if len(ev.PostBody) > 512 || len(ev.Path) > eventcap.FieldBytes || len(ev.Headers["user-agent"]) > eventcap.FieldBytes || !ev.Truncated {
			t.Fatalf("record not cut: body=%d path=%d ua=%d truncated=%v", len(ev.PostBody), len(ev.Path), len(ev.Headers["user-agent"]), ev.Truncated)
		}
	}
}

// A JSONL line longer than the reader's limit must be skipped, not stop the
// collector for good; the records around it are still reported.
func TestCollectSkipsOverlongLine(t *testing.T) {
	long := `{"schema":"honeypot.v1","ts":"2999-04-29T10:00:00+09:00","ip":"203.0.113.9","post_body":"` + strings.Repeat("a", 600*1024) + `"}` + "\n"
	lines := []string{record(t, 1, "a=1", "/before", "", "ua"), long, record(t, 2, "a=2", "/after", "", "ua")}
	// The last line has no trailing newline (a write in progress); it is still read.
	tail := strings.TrimSuffix(record(t, 3, "a=3", "/tail", "", "ua"), "\n")
	lines = append(lines, tail)
	_, cfg := writeJSONL(t, lines)
	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	res := got.(*CollectResult)
	if res.TotalHits != 3 {
		t.Fatalf("total_hits = %d, want 3", res.TotalHits)
	}
	raw, _ := json.Marshal(res)
	var decoded struct {
		SkippedOversize int `json:"skipped_oversize"`
	}
	_ = json.Unmarshal(raw, &decoded)
	if decoded.SkippedOversize != 1 {
		t.Fatalf("skipped_oversize = %d, want 1", decoded.SkippedOversize)
	}
}
