package receiver

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestUnknownAgentStillRunsSignatureCheck は、未登録の agent_id でも署名の計算を
// 飛ばさないことを確かめる。飛ばすと応答までの時間の差で登録済みの id を探れる。
func TestUnknownAgentStillRunsSignatureCheck(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var calls int
	original := verifySignature
	verifySignature = func(key, tsStr string, body []byte, signature string) bool {
		calls++
		return original(key, tsStr, body, signature)
	}
	defer func() { verifySignature = original }()

	h, _ := newTestHandler(t, t.TempDir(), Config{Now: func() time.Time { return now }, Logf: func(string, ...any) {}})
	body := samplePayload("unknown-01")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, signedRequest("unknown-01", "any-key", now, body))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if calls != 1 {
		t.Fatalf("signature checks for an unknown agent = %d, want 1", calls)
	}
}

// TestUnknownAgentRejectedEvenWithDummyKeySignature は、未登録の agent_id の照合に
// 使う鍵で署名を作れても受け入れないことを確かめる。
func TestUnknownAgentRejectedEvenWithDummyKeySignature(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	h, _ := newTestHandler(t, t.TempDir(), Config{Now: func() time.Time { return now }, Logf: func(string, ...any) {}})
	body := samplePayload("unknown-01")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, signedRequest("unknown-01", h.dummyKey, now, body))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// TestForwardedForUsesLastHeaderLine は、X-Forwarded-For が複数行で届いたとき、
// プロキシが最後に足した行の最後の要素を送信元とすることを確かめる。
func TestForwardedForUsesLastHeaderLine(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	body := samplePayload(testAgentID)
	for _, tc := range []struct {
		name  string
		lines []string
		want  int
	}{
		{"client_line_then_proxy_line", []string{"198.51.100.200", "192.0.2.5"}, http.StatusForbidden},
		{"proxy_line_inside_allowlist", []string{"192.0.2.5", "198.51.100.7"}, http.StatusOK},
		{"single_line_appended", []string{"192.0.2.5, 198.51.100.7"}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newTestHandler(t, t.TempDir(), Config{
				AllowedIPs:        []string{"198.51.100.0/24"},
				TrustForwardedFor: true,
				Now:               func() time.Time { return now },
				Logf:              func(string, ...any) {},
			})
			req := signedRequest(testAgentID, testKey, now, body)
			req.RemoteAddr = "127.0.0.1:1234"
			for _, line := range tc.lines {
				req.Header.Add("X-Forwarded-For", line)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
