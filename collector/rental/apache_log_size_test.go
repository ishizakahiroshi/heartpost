package rental

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartpost/collector"
	"github.com/ishizakahiroshi/heartpost/internal/eventcap"
)

// Visitor-controlled strings in the access log must not grow the apache_log
// result without bound: each string is cut and the events stay within a JSON
// budget, with the number of left-out events reported.
func TestApacheLogEventsAreBoundedInSize(t *testing.T) {
	home := t.TempDir()
	logDir := filepath.Join(home, "log")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	longUA := strings.Repeat("<", 8*1024)
	longPath := "/" + strings.Repeat("a", 8*1024)
	var b strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "203.0.113.%d - - [23/Apr/2026:10:20:30 +0900] \"GET %s HTTP/1.1\" 200 1 \"-\" \"%s\"\n", i%250, longPath, longUA)
	}
	today := time.Now().Format("20060102")
	if err := os.WriteFile(filepath.Join(logDir, "access_log_"+today), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := (&ApacheLogCollector{}).Collect(collector.Config{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > eventcap.EventsJSONBytes+4096 {
		t.Fatalf("apache_log result is %d bytes, want <= %d", len(raw), eventcap.EventsJSONBytes+4096)
	}
	var decoded struct {
		AccessCount   int `json:"access_count"`
		EventsDropped int `json:"events_dropped"`
		Events        []struct {
			UA        string `json:"ua"`
			Path      string `json:"path"`
			Truncated bool   `json:"truncated"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.AccessCount != 100 {
		t.Fatalf("access_count = %d, want 100", decoded.AccessCount)
	}
	if len(decoded.Events) == 0 || decoded.EventsDropped == 0 || len(decoded.Events)+decoded.EventsDropped != 100 {
		t.Fatalf("events=%d dropped=%d, want both non-zero and summing to 100", len(decoded.Events), decoded.EventsDropped)
	}
	for _, ev := range decoded.Events {
		if len(ev.UA) > eventcap.FieldBytes || len(ev.Path) > eventcap.FieldBytes || !ev.Truncated {
			t.Fatalf("event not cut: ua=%d path=%d truncated=%v", len(ev.UA), len(ev.Path), ev.Truncated)
		}
	}
}

func TestApacheLogShortEventsAreUnchanged(t *testing.T) {
	home := t.TempDir()
	logDir := filepath.Join(home, "log")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := "203.0.113.10 - - [23/Apr/2026:10:20:30 +0900] \"GET /index.php HTTP/1.1\" 200 123 \"-\" \"curl/8.0\"\n"
	today := time.Now().Format("20060102")
	if err := os.WriteFile(filepath.Join(logDir, "access_log_"+today), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := (&ApacheLogCollector{}).Collect(collector.Config{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "truncated") || strings.Contains(string(raw), "events_dropped") {
		t.Fatalf("short log gained size markers: %s", raw)
	}
}
