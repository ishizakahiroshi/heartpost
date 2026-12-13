package fail2ban

import (
	"testing"
	"time"
)

func TestParseLineAcceptsIPv4AndIPv6(t *testing.T) {
	loc := time.UTC
	for _, tc := range []struct {
		line  string
		event string
		ip    string
	}{
		{"2026-04-15 02:56:23,931 fail2ban.actions [123]: NOTICE [sshd] Ban 192.0.2.9", "ban", "192.0.2.9"},
		{"2026-04-15 02:56:23,931 fail2ban.actions [123]: NOTICE [sshd] Ban 2001:db8::1", "ban", "2001:db8::1"},
		{"2026-04-15 02:56:23,931 fail2ban.actions [123]: NOTICE [sshd] Unban 2001:db8::1", "unban", "2001:db8::1"},
		{"2026-04-15 02:56:23,931 fail2ban.actions [123]: NOTICE [sshd] Restore Ban 2001:db8::2", "restore", "2001:db8::2"},
		{"2026-04-15 02:37:23,458 fail2ban.filter  [123]: INFO   [sshd] Found 2001:db8::3 - 2026-04-15 02:37:23", "found", "2001:db8::3"},
		{"2026-04-15 02:37:23,458 fail2ban.filter  [123]: INFO   [sshd] Found 192.0.2.10 - 2026-04-15 02:37:23", "found", "192.0.2.10"},
	} {
		ev, ok := parseLine(tc.line, loc)
		if !ok || ev.Event != tc.event || ev.IP != tc.ip || ev.Jail != "sshd" {
			t.Errorf("parseLine(%q) = %+v, %v; want event=%s ip=%s", tc.line, ev, ok, tc.event, tc.ip)
		}
	}
}

func TestParseLineRejectsNonAddress(t *testing.T) {
	for _, line := range []string{
		"2026-04-15 02:56:23,931 fail2ban.actions [123]: NOTICE [sshd] Ban not-an-address",
		"2026-04-15 02:56:23,931 fail2ban.actions [123]: NOTICE [sshd] Ban 999.0.2.9",
	} {
		if ev, ok := parseLine(line, time.UTC); ok {
			t.Errorf("parseLine(%q) accepted %+v", line, ev)
		}
	}
}
