package audit_log_tail

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	optional "github.com/ishizakahiroshi/heartpost/collector/optional"
)

func writeAuditLines(t *testing.T, path string, users ...string) {
	t.Helper()
	var b strings.Builder
	for _, u := range users {
		fmt.Fprintf(&b, "{\"time\":\"example\",\"event\":\"LOGIN\",\"user\":%q,\"result\":\"success\"}\n", u)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(b.String()); err != nil {
		t.Fatal(err)
	}
}

func eventUsers(r *CollectResult) []string {
	out := make([]string, 0, len(r.Events))
	for _, ev := range r.Events {
		out = append(out, ev.User)
	}
	return out
}

// TestRolloverReadsSkippedDays は、2 日以上あいだが空いたときに間の日のファイルも
// 名前順に読むことを確かめる。
func TestRolloverReadsSkippedDays(t *testing.T) {
	base := t.TempDir()
	logs := filepath.Join(base, "audit")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := optional.Config{Paths: optional.PathConfig{DataDir: filepath.Join(base, "data"), AuditLog: logs}}
	day1 := filepath.Join(logs, "audit_log.jsonl.2026-01-01")
	writeAuditLines(t, day1, "d1-a")
	if _, err := (&Collector{}).Collect(cfg); err != nil {
		t.Fatal(err)
	}
	writeAuditLines(t, day1, "d1-b")
	writeAuditLines(t, filepath.Join(logs, "audit_log.jsonl.2026-01-02"), "d2-a", "d2-b")
	writeAuditLines(t, filepath.Join(logs, "audit_log.jsonl.2026-01-03"), "d3-a")

	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res := got.(*CollectResult)
	if strings.Join(eventUsers(res), ",") != "d1-b,d2-a,d2-b,d3-a" || res.CurrentFile != "audit_log.jsonl.2026-01-03" {
		t.Fatalf("events=%v current=%s", eventUsers(res), res.CurrentFile)
	}

	got, err = (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res := got.(*CollectResult); res.NewEvents != 0 {
		t.Fatalf("events read twice: %v", eventUsers(res))
	}
}

// TestRolloverStopsInSkippedDayAtBudget は、間の日のファイルの途中で上限に達したら
// そのファイルの位置を保存し、次の回に続きから読むことを確かめる。
func TestRolloverStopsInSkippedDayAtBudget(t *testing.T) {
	base := t.TempDir()
	logs := filepath.Join(base, "audit")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := optional.Config{Paths: optional.PathConfig{DataDir: filepath.Join(base, "data"), AuditLog: logs}}
	writeAuditLines(t, filepath.Join(logs, "audit_log.jsonl.2026-01-01"), "d1-a")
	if _, err := (&Collector{}).Collect(cfg); err != nil {
		t.Fatal(err)
	}
	backlog := make([]string, maxEventsPerCollect+1)
	for i := range backlog {
		backlog[i] = fmt.Sprintf("d2-%d", i)
	}
	writeAuditLines(t, filepath.Join(logs, "audit_log.jsonl.2026-01-02"), backlog...)
	writeAuditLines(t, filepath.Join(logs, "audit_log.jsonl.2026-01-03"), "d3-a")

	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	first := got.(*CollectResult)
	if first.NewEvents != maxEventsPerCollect || first.CurrentFile != "audit_log.jsonl.2026-01-02" {
		t.Fatalf("first batch: n=%d current=%s", first.NewEvents, first.CurrentFile)
	}
	got, err = (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	next := got.(*CollectResult)
	if strings.Join(eventUsers(next), ",") != fmt.Sprintf("d2-%d,d3-a", maxEventsPerCollect) || next.CurrentFile != "audit_log.jsonl.2026-01-03" {
		t.Fatalf("second batch: events=%v current=%s", eventUsers(next), next.CurrentFile)
	}
}

// TestListLogFilesIgnoresNonDailyNames は、日付の名前でないファイル（圧縮済み・書きかけ）を
// 読む対象にしないことを確かめる。
func TestListLogFilesIgnoresNonDailyNames(t *testing.T) {
	logs := t.TempDir()
	for _, name := range []string{"audit_log.jsonl.2026-01-01", "audit_log.jsonl.2026-01-01.gz", "audit_log.jsonl.2026-01-02.tmp", "audit_log.jsonl.latest"} {
		writeAuditLines(t, filepath.Join(logs, name), "x")
	}
	files, err := listLogFiles(logs)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || filepath.Base(files[0]) != "audit_log.jsonl.2026-01-01" {
		t.Fatalf("files=%v", files)
	}
}
