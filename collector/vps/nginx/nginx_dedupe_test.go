package nginx

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ishizakahiroshi/heartpost/collector/vps"
)

// Repeated requests from one address to one path in the same second are separate
// events. They must all be reported once, and not again on the next run.
func TestCollectKeepsSameSecondRequests(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	line := `192.0.2.10 - - [21/Apr/2026:01:05:40 +0900] "GET /login HTTP/1.1" 401 0 "-" "synthetic-ua/1.0"` + "\n"
	if err := os.WriteFile(logPath, []byte(line+line+line), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := vps.Config{Paths: vps.PathConfig{NginxLog: logPath, DataDir: dir}, Rules: vps.RulesConfig{NginxLogLines: 100}}

	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := got.(*CollectResult).NewEvents; n != 3 {
		t.Fatalf("first run new_events = %d, want 3", n)
	}
	got, err = (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := got.(*CollectResult).NewEvents; n != 0 {
		t.Fatalf("second run new_events = %d, want 0", n)
	}
}
