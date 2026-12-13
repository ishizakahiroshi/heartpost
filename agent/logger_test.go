package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// dry-run のログには crontab の行やコマンド行が入るので、ログファイルは本人だけが
// 読める権限で作り、前の版が 0644 で作ったファイルも開いたときに締める。
func TestRotatingWriterLogFileIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}
	dir := t.TempDir()

	t.Run("new file", func(t *testing.T) {
		path := filepath.Join(dir, "new.log")
		w, err := NewRotatingWriter(path, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		assertPerm(t, path, 0o600)
	})

	t.Run("existing 0644 file is tightened", func(t *testing.T) {
		path := filepath.Join(dir, "old.log")
		if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		w, err := NewRotatingWriter(path, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		assertPerm(t, path, 0o600)
	})

	t.Run("truncate on rotation keeps owner only", func(t *testing.T) {
		path := filepath.Join(dir, "rotate.log")
		w, err := NewRotatingWriter(path, 4)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if _, err := w.Write([]byte("first line\n")); err != nil {
			t.Fatal(err)
		}
		// 外から 0644 に戻されても、切り詰めの時に締め直す。
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("second line\n")); err != nil {
			t.Fatal(err)
		}
		assertPerm(t, path, 0o600)
	})
}

func assertPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", filepath.Base(path), got, want)
	}
}
