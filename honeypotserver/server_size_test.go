package honeypotserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Path, query and kept header values chosen by the requester are cut before
// the event is written, so one request cannot produce a JSONL line too long
// for the honeypot collector to read.
func TestHandlerCutsLongRequestValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "honeypot.jsonl")
	s, err := New(Config{JSONLPath: path})
	if err != nil {
		t.Fatal(err)
	}
	longPath := "/" + strings.Repeat("p", 64*1024)
	longQuery := "q=" + strings.Repeat("<", 64*1024)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+longPath+"?"+longQuery, nil)
	for i := 0; i < 8; i++ {
		req.Header.Add("User-Agent", strings.Repeat("<", 16*1024))
	}
	req.Header.Set("Referer", strings.Repeat("r", 64*1024))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rec.Code)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 128*1024 {
		t.Fatalf("event line is %d bytes, want <= %d", len(b), 128*1024)
	}
	var ev Event
	if err := json.Unmarshal(b, &ev); err != nil {
		t.Fatal(err)
	}
	const max = 4096
	if len(ev.Path) > max || len(ev.Query) > max || len(ev.Headers["user-agent"]) > max || len(ev.Headers["referer"]) > max {
		t.Fatalf("values not cut: path=%d query=%d ua=%d referer=%d", len(ev.Path), len(ev.Query), len(ev.Headers["user-agent"]), len(ev.Headers["referer"]))
	}
	var marker map[string]any
	_ = json.Unmarshal(b, &marker)
	if marker["truncated"] != true {
		t.Fatalf("truncated marker missing")
	}
}
