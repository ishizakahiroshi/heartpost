package ssh

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartpost/collector/vps"
	"github.com/ishizakahiroshi/heartpost/internal/eventcap"
)

// A client-chosen user name is written to auth.log as is; the ssh result must
// cut it and keep its events within the JSON budget.
func TestCollectBoundsEventSize(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	longUser := strings.Repeat("<", 8*1024)
	var b strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "2026-04-21T01:08:%02d.%06d+09:00 example-host sshd[100]: Invalid user %s%d from 192.0.2.%d port %d\n", i%60, i, longUser, i, i%250, 40000+i)
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := vps.Config{Paths: vps.PathConfig{AuthLog: logPath, DataDir: dir}, Rules: vps.RulesConfig{AuthLogLines: 500}}
	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > eventcap.EventsJSONBytes+4096 {
		t.Fatalf("ssh result is %d bytes, want <= %d", len(raw), eventcap.EventsJSONBytes+4096)
	}
	var decoded struct {
		NewEvents     int `json:"new_events"`
		EventsDropped int `json:"events_dropped"`
		Events        []struct {
			User      string `json:"user"`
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
		if len(ev.User) > eventcap.FieldBytes || !ev.Truncated {
			t.Fatalf("event not cut: user=%d truncated=%v", len(ev.User), ev.Truncated)
		}
	}
}
