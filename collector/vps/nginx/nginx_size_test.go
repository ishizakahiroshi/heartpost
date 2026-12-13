package nginx

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartpost/collector/vps"
	"github.com/ishizakahiroshi/heartpost/internal/eventcap"
)

// New access-log lines with visitor-controlled long strings must not grow the
// nginx result without bound. The local JSONL keeps the full lines so that the
// duplicate check of the next run still matches.
func TestCollectBoundsEventSizeAndKeepsJSONLFull(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	longUA := strings.Repeat("<", 8*1024)
	longPath := "/" + strings.Repeat("b", 8*1024)
	var b strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "192.0.2.%d - - [21/Apr/2026:01:05:%02d +0900] \"GET %s%d HTTP/1.1\" 200 1 \"-\" \"%s\"\n", i%250, i%60, longPath, i, longUA)
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := vps.Config{Paths: vps.PathConfig{NginxLog: logPath, DataDir: dir}, Rules: vps.RulesConfig{NginxLogLines: 500}}

	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > eventcap.EventsJSONBytes+4096 {
		t.Fatalf("nginx result is %d bytes, want <= %d", len(raw), eventcap.EventsJSONBytes+4096)
	}
	var decoded struct {
		NewEvents     int `json:"new_events"`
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
	if decoded.NewEvents != 100 || len(decoded.Events) == 0 || len(decoded.Events)+decoded.EventsDropped != 100 {
		t.Fatalf("new=%d events=%d dropped=%d", decoded.NewEvents, len(decoded.Events), decoded.EventsDropped)
	}
	for _, ev := range decoded.Events {
		if len(ev.UA) > eventcap.FieldBytes || len(ev.Path) > eventcap.FieldBytes || !ev.Truncated {
			t.Fatalf("event not cut: ua=%d path=%d truncated=%v", len(ev.UA), len(ev.Path), ev.Truncated)
		}
	}

	f, err := os.Open(filepath.Join(dir, "logs", "nginx.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	lines := 0
	for sc.Scan() {
		var ev NginxEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		if len(ev.UA) != len(longUA) {
			t.Fatalf("jsonl ua length = %d, want the full %d", len(ev.UA), len(longUA))
		}
		lines++
	}
	if lines != 100 {
		t.Fatalf("jsonl lines = %d, want 100", lines)
	}

	again, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := again.(*CollectResult).NewEvents; n != 0 {
		t.Fatalf("second run new_events = %d, want 0 (duplicates must still match)", n)
	}
}
