package ssh

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ishizakahiroshi/heartpost/collector/vps"
)

// Parallel attempts from one address in the same second are separate events.
// They must all be reported once, and not again on the next run.
func TestCollectKeepsSameSecondAttempts(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	lines := "2026-04-21T01:08:30.100000+09:00 example-host sshd[101]: Failed password for root from 192.0.2.7 port 40001 ssh2\n" +
		"2026-04-21T01:08:30.200000+09:00 example-host sshd[102]: Failed password for admin from 192.0.2.7 port 40002 ssh2\n" +
		"2026-04-21T01:08:30.300000+09:00 example-host sshd[103]: Failed password for root from 192.0.2.7 port 40003 ssh2\n"
	if err := os.WriteFile(logPath, []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := vps.Config{Paths: vps.PathConfig{AuthLog: logPath, DataDir: dir}, Rules: vps.RulesConfig{AuthLogLines: 100}}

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
