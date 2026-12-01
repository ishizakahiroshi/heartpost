package updates

import (
	"errors"
	"testing"
)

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
