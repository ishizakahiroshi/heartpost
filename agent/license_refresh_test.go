package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// refreshFailingVerifier hands out a token on the first monitor check and
// fails every later one, as when the license monitor goes down mid-run.
type refreshFailingVerifier struct {
	*fakeVerifier
}

func (v refreshFailingVerifier) VerifyWithMonitor(ctx context.Context, id, key, endpoint string) (string, error) {
	v.mu.Lock()
	first := v.verifications == 0
	v.mu.Unlock()
	if first {
		return v.fakeVerifier.VerifyWithMonitor(ctx, id, key, endpoint)
	}
	v.mu.Lock()
	v.verifications++
	v.mu.Unlock()
	return "", errors.New("license monitor unavailable")
}

func TestPrimary401RefreshFailureKeepsSecondaryDelivery(t *testing.T) {
	for _, tc := range []struct {
		name    string
		relaxed bool
	}{{"relaxed_retry_rejected", true}, {"strict_refresh_failed", false}} {
		t.Run(tc.name, func(t *testing.T) {
			var primary, secondary atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/primary" {
					primary.Add(1)
					w.WriteHeader(401)
					return
				}
				secondary.Add(1)
				w.WriteHeader(204)
			}))
			defer server.Close()
			verifier := refreshFailingVerifier{&fakeVerifier{}}
			opts := testOptions()
			opts.DryRun = false
			opts.SendFailurePolicy = ReturnFailure
			opts.License = &LicenseOptions{Verifier: verifier, Key: "example", PrimaryEndpoint: server.URL, RefreshPrimary401: true, PrimaryTargetName: "primary", Relaxed: tc.relaxed, VerifyTimeout: time.Second}
			opts.Targets = []Target{{Name: "primary", Endpoint: server.URL, Path: "/primary", APIKey: "example-key", Timeout: time.Second}, {Name: "secondary", Endpoint: server.URL, Path: "/secondary", APIKey: "example-key", Timeout: time.Second}}
			r, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Run(context.Background()); err != nil {
				t.Fatalf("secondary delivery was discarded by the primary refresh failure: %v", err)
			}
			if secondary.Load() != 1 {
				t.Fatalf("secondary attempts = %d", secondary.Load())
			}
		})
	}
}

func TestPrimary401RefreshFailureAloneStillFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer server.Close()
	opts := testOptions()
	opts.DryRun = false
	opts.SendFailurePolicy = ReturnFailure
	opts.License = &LicenseOptions{Verifier: refreshFailingVerifier{&fakeVerifier{}}, Key: "example", PrimaryEndpoint: server.URL, RefreshPrimary401: true, PrimaryTargetName: "primary", Relaxed: true, VerifyTimeout: time.Second}
	opts.Targets = []Target{{Name: "primary", Endpoint: server.URL, APIKey: "example-key", Timeout: time.Second}}
	r, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Run(context.Background()); err == nil {
		t.Fatal("primary-only 401 retry failure was not reported under ReturnFailure")
	}
}
