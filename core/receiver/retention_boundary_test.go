package receiver

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A report file holds a whole UTC day. It may be removed only once its last
// moment (the next day's 00:00) is older than retention_days.
func TestRetentionKeepsFileWithRecordsInsidePeriod(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	// 30 seconds after midnight: yesterday's file still has a record from 30 seconds ago.
	now := time.Date(2026, 11, 29, 0, 0, 30, 0, time.UTC)
	yesterday := filepath.Join(dir, reportsDirName, "report_"+testAgentID+"_20261128.jsonl")
	dayBefore := filepath.Join(dir, reportsDirName, "report_"+testAgentID+"_20261127.jsonl")
	for _, p := range []string{yesterday, dayBefore} {
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := store.Append(Record{AgentID: testAgentID}, now); err != nil {
		t.Fatalf("Append: %v", err)
	}

	if _, err := os.Stat(yesterday); err != nil {
		t.Errorf("yesterday's report is within retention_days and must be kept: %v", err)
	}
	if _, err := os.Stat(dayBefore); !os.IsNotExist(err) {
		t.Errorf("a report whose whole day is older than retention_days should be deleted, stat err = %v", err)
	}
}
