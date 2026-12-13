package updates

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"testing"
	"time"
)

// apt list --upgradable を読めなかったときは、0 件ではなく error と理由を返す。
// 読めて 0 件のときだけ ok で 0 件になる。
func TestUpgradableListSeparatesFailureFromZero(t *testing.T) {
	orig, origTimeout := runAptList, aptListTimeout
	t.Cleanup(func() { runAptList, aptListTimeout = orig, origTimeout })
	aptListTimeout = 50 * time.Millisecond

	const twoUpdates = "Listing...\n" +
		"openssl/noble-updates,noble-security 3.0.13-0ubuntu3.6 amd64 [upgradable from: 3.0.13-0ubuntu3.5]\n" +
		"tzdata/noble-updates 2026a-0ubuntu0.24.04 all [upgradable from: 2025b-0ubuntu0.24.04.1]\n"

	cases := []struct {
		name       string
		run        func(context.Context) ([]byte, error)
		wantLines  int
		wantStatus string
		wantReason string
	}{
		{"ok with updates", func(context.Context) ([]byte, error) { return []byte(twoUpdates), nil }, 2, "ok", ""},
		{"ok with none", func(context.Context) ([]byte, error) { return []byte("Listing...\n"), nil }, 0, "ok", ""},
		{"ok with empty output", func(context.Context) ([]byte, error) { return nil, nil }, 0, "ok", ""},
		{"apt missing", func(context.Context) ([]byte, error) {
			return nil, &exec.Error{Name: "apt", Err: exec.ErrNotFound}
		}, 0, "error", "not_found"},
		{"non-zero exit", func(context.Context) ([]byte, error) {
			return []byte("Listing...\n"), errors.New("exit status 100")
		}, 0, "error", "failed"},
		{"timeout", func(ctx context.Context) ([]byte, error) {
			<-ctx.Done()
			return nil, errors.New("signal: killed")
		}, 0, "error", "timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runAptList = tc.run
			lines, status, reason := upgradableList()
			if len(lines) != tc.wantLines || status != tc.wantStatus || reason != tc.wantReason {
				t.Errorf("got (%d lines, %q, %q), want (%d, %q, %q)", len(lines), status, reason, tc.wantLines, tc.wantStatus, tc.wantReason)
			}
		})
	}
}

// 見出しが無い出力でも 1 件目を落とさない。
func TestParseUpgradableDoesNotDropFirstLineWithoutHeader(t *testing.T) {
	raw := "openssl/noble-security 3.0.13-0ubuntu3.6 amd64 [upgradable from: 3.0.13-0ubuntu3.5]\n"
	got := parseUpgradable(raw)
	want := []string{"openssl/noble-security 3.0.13-0ubuntu3.6 amd64 [upgradable from: 3.0.13-0ubuntu3.5]"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseUpgradable = %q, want %q", got, want)
	}
}

// systemctl is-active exits non-zero for a unit that is not active, but still
// prints the state. update_svc must carry that state rather than "".
func TestUnitActiveStateKeepsStateOnNonZeroExit(t *testing.T) {
	orig := runIsActive
	t.Cleanup(func() { runIsActive = orig })

	for _, state := range []string{"inactive", "failed"} {
		runIsActive = func(string) ([]byte, error) {
			return []byte(state + "\n"), errors.New("exit status 3")
		}
		if got := unitActiveState("unattended-upgrades"); got != state {
			t.Errorf("unitActiveState = %q, want %q", got, state)
		}
	}

	runIsActive = func(string) ([]byte, error) { return []byte("active\n"), nil }
	if got := unitActiveState("unattended-upgrades"); got != "active" {
		t.Errorf("unitActiveState = %q, want active", got)
	}
}
