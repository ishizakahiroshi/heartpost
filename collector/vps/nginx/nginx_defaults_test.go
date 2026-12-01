package nginx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ishizakahiroshi/heartpost/collector/vps"
)

// nginx_log_lines left out (0) must use the collector's default, as the example
// config says, instead of reading nothing on every run.
func TestCollectZeroLinesUsesDefault(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	var b strings.Builder
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, "192.0.2.%d - - [21/Apr/2026:01:05:%02d +0900] \"GET /p%d HTTP/1.1\" 200 1 \"-\" \"ua\"\n", i+1, i, i)
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := vps.Config{Paths: vps.PathConfig{NginxLog: logPath, DataDir: dir}}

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

// An empty nginx_log means "not configured": no report and no error.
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
	logPath := filepath.Join(work, "access.log")
	line := "192.0.2.1 - - [21/Apr/2026:01:05:00 +0900] \"GET / HTTP/1.1\" 200 1 \"-\" \"ua\"\n"
	if err := os.WriteFile(logPath, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := vps.Config{Paths: vps.PathConfig{NginxLog: logPath}}

	got, err := (&Collector{}).Collect(cfg)
	if err == nil || !strings.Contains(err.Error(), "paths.data_dir is required") {
		t.Fatalf("Collect = (%v, %v), want a paths.data_dir error", got, err)
	}
	if _, statErr := os.Stat(filepath.Join(work, "logs")); !os.IsNotExist(statErr) {
		t.Fatalf("logs/ was created under the working directory (stat err %v)", statErr)
	}
}
