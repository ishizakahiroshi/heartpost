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

// recordedIP sends one request through a server built from cfg and returns the
// IP written to the JSONL file.
func recordedIP(t *testing.T, cfg Config, prepare func(*http.Request)) string {
	t.Helper()
	dir := t.TempDir()
	cfg.JSONLPath = filepath.Join(dir, "honeypot.jsonl")
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/.env", nil)
	prepare(req)
	s.Handler().ServeHTTP(httptest.NewRecorder(), req)

	b, err := os.ReadFile(cfg.JSONLPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var ev Event
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(b))), &ev); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	return ev.IP
}

// By default the forwarding headers are written by the requester and must not
// decide the recorded IP: only the TCP peer is used.
func TestClientIPDefaultIgnoresForwardingHeaders(t *testing.T) {
	got := recordedIP(t, Config{}, func(r *http.Request) {
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Real-IP", "198.51.100.7")
		r.Header.Set("X-Forwarded-For", "198.51.100.8, 203.0.113.9")
	})
	if got != "127.0.0.1" {
		t.Fatalf("ip = %q, want the TCP peer 127.0.0.1", got)
	}
}

// With TrustForwardedFor and a loopback peer (the local reverse proxy), the last
// X-Forwarded-For entry of the last header line — the one the proxy added — is
// used. Earlier entries and X-Real-IP can be set by the requester.
func TestClientIPTrustedUsesLastForwardedHop(t *testing.T) {
	got := recordedIP(t, Config{TrustForwardedFor: true}, func(r *http.Request) {
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Real-IP", "198.51.100.7")
		r.Header.Add("X-Forwarded-For", "198.51.100.8")
		r.Header.Add("X-Forwarded-For", "198.51.100.9, 203.0.113.10")
	})
	if got != "203.0.113.10" {
		t.Fatalf("ip = %q, want the last forwarded hop 203.0.113.10", got)
	}
}

// X-Real-IP is never read, even when forwarding headers are trusted.
func TestClientIPTrustedIgnoresRealIP(t *testing.T) {
	got := recordedIP(t, Config{TrustForwardedFor: true}, func(r *http.Request) {
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Real-IP", "198.51.100.7")
	})
	if got != "127.0.0.1" {
		t.Fatalf("ip = %q, want the TCP peer 127.0.0.1", got)
	}
}

// The header is trusted only when the peer is loopback, as in core/receiver.
func TestClientIPTrustedNeedsLoopbackPeer(t *testing.T) {
	got := recordedIP(t, Config{TrustForwardedFor: true}, func(r *http.Request) {
		r.RemoteAddr = "192.0.2.50:40000"
		r.Header.Set("X-Forwarded-For", "203.0.113.10")
	})
	if got != "192.0.2.50" {
		t.Fatalf("ip = %q, want the TCP peer 192.0.2.50", got)
	}
}

// A last hop that is not an IP falls back to the TCP peer.
func TestClientIPTrustedInvalidHopFallsBack(t *testing.T) {
	got := recordedIP(t, Config{TrustForwardedFor: true}, func(r *http.Request) {
		r.RemoteAddr = "[::1]:40000"
		r.Header.Set("X-Forwarded-For", "203.0.113.10, not-an-ip")
	})
	if got != "::1" {
		t.Fatalf("ip = %q, want the TCP peer ::1", got)
	}
}
