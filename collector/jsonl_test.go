package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type jsonlTestRecord struct {
	Key string `json:"key"`
}

func newJSONLTestCollector(dir string, maxBytes int64) *JSONLLogCollector[jsonlTestRecord] {
	return &JSONLLogCollector[jsonlTestRecord]{
		JSONLPath: filepath.Join(dir, "events.jsonl"),
		MaxBytes:  maxBytes,
		ParseLine: func(line string) (jsonlTestRecord, bool) {
			line = strings.TrimSpace(line)
			return jsonlTestRecord{Key: line}, line != ""
		},
		SeenKey: func(r jsonlTestRecord) string { return r.Key },
	}
}

// Rotating the JSONL to .1 must not make the next run treat the lines it has
// already recorded as new.
func TestRunAfterRotationKeepsSeenRecords(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "source.log")
	if err := os.WriteFile(logPath, []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newJSONLTestCollector(dir, 1) // any write rotates

	first, err := c.Run(logPath, 100)
	if err != nil || len(first) != 3 {
		t.Fatalf("first run = %v, %v; want 3 records", first, err)
	}
	if _, err := os.Stat(c.JSONLPath + ".1"); err != nil {
		t.Fatalf("rotation did not happen: %v", err)
	}

	second, err := c.Run(logPath, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 0 {
		t.Fatalf("records sent again after rotation: %v", second)
	}
}

// Without CountDuplicates the existing behaviour stays: a repeated key is sent once.
func TestDefaultCollapsesRepeatedKeys(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "source.log")
	if err := os.WriteFile(logPath, []byte("a\na\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newJSONLTestCollector(dir, 0)
	if got, err := c.Run(logPath, 100); err != nil || len(got) != 2 {
		t.Fatalf("run = %v, %v; want 2 records", got, err)
	}
}
