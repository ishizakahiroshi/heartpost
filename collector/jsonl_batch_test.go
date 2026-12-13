package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With CountDuplicates, lines with the same key are counted rather than collapsed.
func TestCountDuplicatesKeepsRepeatedKeys(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "source.log")
	if err := os.WriteFile(logPath, []byte("a\na\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newJSONLTestCollector(dir, 0)
	c.CountDuplicates = true

	if got, err := c.Run(logPath, 100); err != nil || len(got) != 3 {
		t.Fatalf("first run = %v, %v; want 3 records", got, err)
	}
	if got, err := c.Run(logPath, 100); err != nil || len(got) != 0 {
		t.Fatalf("second run = %v, %v; want none", got, err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("a\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got, err := c.Run(logPath, 100)
	if err != nil || len(got) != 1 || got[0].Key != "a" {
		t.Fatalf("third run = %v, %v; want one new a", got, err)
	}
}

// CountDuplicates also counts the records rotated to .1.
func TestCountDuplicatesAfterRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "source.log")
	if err := os.WriteFile(logPath, []byte("a\na\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newJSONLTestCollector(dir, 1)
	c.CountDuplicates = true
	if got, err := c.Run(logPath, 100); err != nil || len(got) != 2 {
		t.Fatalf("first run = %v, %v", got, err)
	}
	if got, err := c.Run(logPath, 100); err != nil || len(got) != 0 {
		t.Fatalf("second run after rotation = %v, %v; want none", got, err)
	}
}

// A batch is not recorded until Commit, and Commit records it once.
func TestBatchRecordsOnlyOnCommit(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "source.log")
	if err := os.WriteFile(logPath, []byte("a\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newJSONLTestCollector(dir, 0)

	b := c.NewBatch()
	if got, err := b.Read(logPath, 100); err != nil || len(got) != 2 {
		t.Fatalf("read = %v, %v", got, err)
	}
	if _, err := os.Stat(c.JSONLPath); !os.IsNotExist(err) {
		t.Fatalf("jsonl written before commit: %v", err)
	}
	if got, err := c.NewBatch().Read(logPath, 100); err != nil || len(got) != 2 {
		t.Fatalf("uncommitted records should be read again: %v, %v", got, err)
	}
	if err := b.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := b.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := c.NewBatch().Read(logPath, 100); err != nil || len(got) != 0 {
		t.Fatalf("committed records read again: %v, %v", got, err)
	}
	data, err := os.ReadFile(c.JSONLPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "\n"); n != 2 {
		t.Fatalf("jsonl has %d lines, want 2 (Commit twice must not append twice)", n)
	}
}

// Settle records at once by default and defers to the caller when deferral is on.
func TestSettleFollowsDeferSetting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "source.log")
	if err := os.WriteFile(logPath, []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newJSONLTestCollector(dir, 0)

	SetDeferJSONLCommit(true)
	defer SetDeferJSONLCommit(false)
	b := c.NewBatch()
	if _, err := b.Read(logPath, 100); err != nil {
		t.Fatal(err)
	}
	commit, err := b.Settle()
	if err != nil || commit == nil {
		t.Fatalf("deferred settle: commit nil=%v err=%v; want a commit func", commit == nil, err)
	}
	if _, err := os.Stat(c.JSONLPath); !os.IsNotExist(err) {
		t.Fatalf("jsonl written before the deferred commit: %v", err)
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.JSONLPath); err != nil {
		t.Fatalf("deferred commit did not record: %v", err)
	}

	SetDeferJSONLCommit(false)
	if err := os.WriteFile(logPath, []byte("a\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b = c.NewBatch()
	if got, err := b.Read(logPath, 100); err != nil || len(got) != 1 {
		t.Fatalf("read = %v, %v", got, err)
	}
	if commit, err := b.Settle(); err != nil || commit != nil {
		t.Fatalf("immediate settle: commit nil=%v err=%v; want nil, nil", commit == nil, err)
	}
	if got, err := c.NewBatch().Read(logPath, 100); err != nil || len(got) != 0 {
		t.Fatalf("immediate settle did not record: %v, %v", got, err)
	}
}
