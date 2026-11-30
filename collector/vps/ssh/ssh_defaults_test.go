package ssh

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartpost/collector/vps"
)

// auth_log_lines left out (0) must use the collector's default, as the example
// config says, instead of reading nothing on every run.
func TestCollectZeroLinesUsesDefault(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	var b strings.Builder
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, "2026-04-21T01:08:%02d.000000+09:00 example-host sshd[100]: Invalid user u%d from 192.0.2.%d port %d\n", i, i, i+1, 40000+i)
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := vps.Config{Paths: vps.PathConfig{AuthLog: logPath, DataDir: dir}}

	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, ok := got.(*CollectResult)
	if !ok {
		t.Fatalf("result type %T", got)
	}
	if res.NewEvents != 5 {
		t.Fatalf("new_events = %d, want 5", res.NewEvents)
	}
}

// An empty auth_log means "not configured": no report and no error.
func TestCollectEmptyPathReportsNothing(t *testing.T) {
	cfg := vps.Config{Paths: vps.PathConfig{DataDir: t.TempDir()}}
	got, err := (&Collector{}).Collect(cfg)
	if err != nil || got != nil {
		t.Fatalf("Collect = (%v, %v), want (nil, nil)", got, err)
	}
}

// An empty data_dir must stop the collector with a reason, as http_outcome does,
// instead of creating logs/ under whatever the working directory happens to be.
func TestCollectEmptyDataDirErrors(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	logPath := filepath.Join(work, "auth.log")
	line := "2026-04-21T01:08:00.000000+09:00 example-host sshd[100]: Invalid user u0 from 192.0.2.1 port 40000\n"
	if err := os.WriteFile(logPath, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := vps.Config{Paths: vps.PathConfig{AuthLog: logPath}}

	got, err := (&Collector{}).Collect(cfg)
	if err == nil || !strings.Contains(err.Error(), "paths.data_dir is required") {
		t.Fatalf("Collect = (%v, %v), want a paths.data_dir error", got, err)
	}
	if _, statErr := os.Stat(filepath.Join(work, "logs")); !os.IsNotExist(statErr) {
		t.Fatalf("logs/ was created under the working directory (stat err %v)", statErr)
	}
}
