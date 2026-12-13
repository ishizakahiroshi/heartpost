package activity

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ishizakahiroshi/heartpost/collector"
	"github.com/ishizakahiroshi/heartpost/collector/vps"
)

func TestMaskSecrets(t *testing.T) {
	dummyBearer := strings.Repeat("x", 16)
	dummyToken := strings.Repeat("z", 12)
	dummyGH := "ghp_" + strings.Repeat("a", 20)
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   "curl -H 'Author" + "ization: Bea" + "rer " + dummyBearer + "' https://user:pass123@example.com/api",
			want: "curl -H 'Authorization: Bearer ***' https://***@example.com/api",
		},
		{
			in:   "deploy --api_key=" + dummyToken + " --tok" + "en=" + dummyToken,
			want: "deploy --api_key=*** --token=***",
		},
		{
			in:   "export KEY=" + dummyGH,
			want: "export KEY=***",
		},
		{
			in:   "systemctl status example.service",
			want: "systemctl status example.service",
		},
	}
	for _, tc := range cases {
		got := MaskSecrets(tc.in)
		if got != tc.want {
			t.Errorf("MaskSecrets(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCollectSyntheticActivity(t *testing.T) {
	jst := time.FixedZone("JST", 9*3600)
	collector.SetLocation(jst)
	t.Cleanup(func() { collector.SetLocation(time.Local) })

	tmpDir := t.TempDir()
	authLog := filepath.Join(tmpDir, "auth.log")
	authContent := strings.Join([]string{
		"2026-12-12T10:05:00.123456+09:00 host-alpha sshd[1001]: Accepted publickey for alice from 203.0.113.10 port 51234 ssh2",
		"2026-12-12T10:10:00.000000+09:00 host-alpha sudo[1002]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart app --token=topsecret999",
		"2026-12-12T10:20:00.000000+09:00 host-alpha sshd[1001]: Disconnected from user alice 203.0.113.10 port 51234",
	}, "\n") + "\n"
	if err := os.WriteFile(authLog, []byte(authContent), 0600); err != nil {
		t.Fatal(err)
	}

	tsStatus := `{
		"Peer": {
			"node-1": {
				"HostName": "workstation-1",
				"DNSName": "workstation-1.example.ts.net.",
				"TailscaleIPs": ["203.0.113.10"]
			}
		}
	}`

	journalOut := strings.Join([]string{
		`2026-12-12T11:00:00+0900 host-alpha tailscaled[500]: audit: SSH login: user=ops uid=1001 from=203.0.113.10 ts_user=alice@example.com node=workstation-1.example.ts.net.`,
		`2026-12-12T11:05:00+0900 host-alpha sudo[501]: ops : PWD=/home/ops ; USER=root ; COMMAND=/usr/bin/apt-get update`,
	}, "\n") + "\n"

	psOut := strings.Join([]string{
		"100 1 root ? 3600 12 4096 0.1 0.2 /usr/sbin/tailscaled",
		"150 1 root ? 99999 4 2048 0.0 0.1 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		"151 150 root ? 5 0 1024 0.0 0.1 sshd: [accepted]",
		"200 100 ops ? 900 1 8192 0.0 0.1 /usr/sbin/tailscaled be-child ssh --local-user=ops --remote-user=alice@example.com --remote-ip=203.0.113.10",
		"201 200 ops pts/0 890 1 4096 0.0 0.1 -bash",
		"202 201 ops pts/0 120 18 194560 2.5 2.4 /usr/local/bin/claude --project demo --api_key=dontleakthis",
		"299 150 root ? 600 0 2048 0.0 0.1 sshd: alice [priv]",
		"300 299 alice pts/1 600 1 4096 0.0 0.1 sshd: alice@pts/1",
		"301 300 alice pts/1 590 1 4096 0.0 0.1 -bash",
		"302 301 alice pts/1 30 3 65536 0.5 1.0 node /opt/tools/codex/codex.js review",
		"400 1 bob ? 10 0 1024 0.0 0.1 grep claude /var/log/syslog",
	}, "\n")

	c := &Collector{
		nowFn: func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, jst) },
		runCmdFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch name {
			case "tailscale":
				return []byte(tsStatus), nil
			case "ps":
				return []byte(psOut), nil
			case "journalctl":
				return []byte(journalOut), nil
			default:
				return nil, nil
			}
		},
	}

	raw, err := c.Collect(vps.Config{
		AgentID: "alpha-vps-host1",
		Paths:   vps.PathConfig{AuthLog: authLog},
	})
	if err != nil {
		t.Fatalf("Collect error: %v", err)
	}
	res, ok := raw.(*Result)
	if !ok {
		t.Fatalf("expected *Result, got %T", raw)
	}

	if len(res.Sessions) != 2 {
		t.Fatalf("expected 2 active sessions, got %d: %+v", len(res.Sessions), res.Sessions)
	}
	if res.Sessions[0].Kind != "tailscale_ssh" || res.Sessions[0].RemoteHost != "workstation-1" {
		t.Errorf("unexpected first session: %+v", res.Sessions[0])
	}
	for _, cmd := range res.Sessions[0].Commands {
		if strings.Contains(cmd, "dontleakthis") {
			t.Errorf("secret was not masked in session commands: %q", cmd)
		}
	}

	if len(res.AIProcesses) != 2 {
		t.Fatalf("expected 2 AI processes (grep must be excluded), got %d: %+v", len(res.AIProcesses), res.AIProcesses)
	}
	if res.AIProcesses[0].Name != "claude" || res.AIProcesses[1].Name != "codex" {
		t.Errorf("unexpected AI processes: %+v", res.AIProcesses)
	}
	if strings.Contains(res.AIProcesses[0].Summary, "dontleakthis") {
		t.Errorf("secret was not masked in AI summary: %q", res.AIProcesses[0].Summary)
	}

	if res.Summary.ActiveSSHSessions != 2 || res.Summary.ActiveAIProcesses != 2 || res.Summary.SudoToday != 2 {
		t.Errorf("unexpected summary: %+v", res.Summary)
	}

	foundMaskedSudo := false
	for _, ev := range res.Events {
		if strings.Contains(ev.Command, "topsecret999") {
			t.Errorf("secret leaked in event command: %+v", ev)
		}
		if ev.Event == "sudo" && strings.Contains(ev.Command, "--token=***") {
			foundMaskedSudo = true
		}
	}
	if !foundMaskedSudo {
		t.Errorf("expected masked sudo event in %+v", res.Events)
	}
}

func TestAIActivityStateAndBridgeGrouping(t *testing.T) {
	jst := time.FixedZone("JST", 9*3600)
	collector.SetLocation(jst)
	t.Cleanup(func() { collector.SetLocation(time.Local) })

	dataDir := t.TempDir()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, jst)

	psSample1 := strings.Join([]string{
		"500 1 alice ? 10000 0 2048 0.0 0.0 /usr/lib/claude-desktop/resources/chrome-native-host chrome-extension://example",
		"600 1 alice pts/2 7200 10 4096 0.0 0.1 -bash",
		"601 600 alice pts/2 7200 500 189440 0.1 2.3 claude",
		"700 1 bob ? 3600 5 6144 0.1 0.1 tmux new -d -s rc claude remote-control",
		"701 700 bob pts/3 3600 20 61440 0.1 0.7 claude remote-control",
		"702 701 bob pts/3 3500 15 102400 0.1 1.0 /opt/share/claude/versions/2.1.346 --print",
		"703 701 bob pts/3 3400 10 102400 0.1 1.0 /opt/share/claude/versions/2.1.346 --print",
		"800 1 alice pts/4 600 50 102400 0.5 1.2 codex review",
	}, "\n")

	psSample2 := strings.Join([]string{
		"500 1 alice ? 12100 0 2048 0.0 0.0 /usr/lib/claude-desktop/resources/chrome-native-host chrome-extension://example",
		"600 1 alice pts/2 9300 10 4096 0.0 0.1 -bash",
		"601 600 alice pts/2 9300 500 189440 0.1 2.3 claude",
		"700 1 bob ? 5700 5 6144 0.1 0.1 tmux new -d -s rc claude remote-control",
		"701 700 bob pts/3 5700 20 61440 0.1 0.7 claude remote-control",
		"702 701 bob pts/3 5600 15 102400 0.1 1.0 /opt/share/claude/versions/2.1.346 --print",
		"703 701 bob pts/3 5500 10 102400 0.1 1.0 /opt/share/claude/versions/2.1.346 --print",
		"800 1 alice pts/4 2700 65 102400 1.2 1.2 codex review",
	}, "\n")

	currentPS := psSample1
	c := &Collector{
		nowFn: func() time.Time { return now },
		runCmdFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "ps" {
				return []byte(currentPS), nil
			}
			return nil, nil
		},
	}

	cfg := vps.Config{
		AgentID: "alpha-vps-host1",
		Paths:   vps.PathConfig{DataDir: dataDir},
	}

	// First observation records baseline CPU time.
	if _, err := c.Collect(cfg); err != nil {
		t.Fatalf("first Collect error: %v", err)
	}

	// Second observation 35 minutes later distinguishes working vs stale idle vs bridge.
	now = now.Add(35 * time.Minute)
	currentPS = psSample2
	raw, err := c.Collect(cfg)
	if err != nil {
		t.Fatalf("second Collect error: %v", err)
	}
	res := raw.(*Result)

	if len(res.AIProcesses) != 3 {
		t.Fatalf("expected 3 AI entries (2 children folded into bridge, native host excluded), got %d: %+v", len(res.AIProcesses), res.AIProcesses)
	}

	byPID := make(map[int]AIProcess)
	for _, p := range res.AIProcesses {
		byPID[p.PID] = p
	}

	idleProc := byPID[601]
	if idleProc.State != "stale_idle" || idleProc.Role != "interactive" || idleProc.Origin != "tty:pts/2" {
		t.Errorf("unexpected stale idle proc: %+v", idleProc)
	}
	if idleProc.IdleSec != 2100 || idleProc.RSSMB != 185.0 {
		t.Errorf("unexpected idle duration / RSS: %+v", idleProc)
	}

	bridgeProc := byPID[701]
	if bridgeProc.Role != "bridge" || bridgeProc.State != "bridge" || bridgeProc.ChildCount != 2 || bridgeProc.Origin != "tmux:rc" {
		t.Errorf("unexpected bridge proc: %+v", bridgeProc)
	}
	if bridgeProc.TotalRSSMB != 260.0 {
		t.Errorf("expected bridge TotalRSSMB=260.0, got %+v", bridgeProc)
	}

	activeProc := byPID[800]
	if activeProc.State != "active" || activeProc.CPUDeltaSec != 15 || activeProc.IdleSec != 0 {
		t.Errorf("unexpected active proc: %+v", activeProc)
	}

	if res.Summary.WorkingAICount != 1 || res.Summary.StaleIdleAICount != 1 || res.Summary.BridgeAICount != 1 {
		t.Errorf("unexpected AI summary counts: %+v", res.Summary)
	}
}

func TestEnrichSSHDSessionRemote(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 34, 0, 0, time.FixedZone("JST", 9*3600))
	sessions := []ActiveSession{
		// Started 12:33:43; Accepted at 12:33:42 from the devbox node.
		{ID: "sshd-1", Kind: "sshd", LocalUser: "devbox", ElapsedSec: 17},
		// Started 11:50; only an old, disconnected alice login exists.
		{ID: "sshd-2", Kind: "sshd", LocalUser: "alice", ElapsedSec: 44 * 60},
		// Tailscale SSH already carries its source; leave it alone.
		{ID: "ts-3", Kind: "tailscale_ssh", LocalUser: "ops", RemoteIP: "203.0.113.10", ElapsedSec: 60},
	}
	events := []Event{
		{TS: "2026-12-13T12:33:42+09:00", Event: "ssh_login", User: "devbox", IP: "192.0.2.21", Method: "publickey"},
		{TS: "2026-12-13T10:05:00+09:00", Event: "ssh_login", User: "alice", IP: "203.0.113.99", Method: "publickey"},
		{TS: "2026-12-13T12:33:50+09:00", Event: "ssh_login", User: "someone-else", IP: "198.51.100.7", Method: "publickey"},
	}
	peers := map[string]string{"192.0.2.21": "devbox"}

	enrichSSHDSessionRemote(sessions, events, peers, now)

	if sessions[0].RemoteIP != "192.0.2.21" || sessions[0].RemoteHost != "devbox" {
		t.Errorf("expected devbox session enriched, got %+v", sessions[0])
	}
	if sessions[1].RemoteIP != "" || sessions[1].RemoteHost != "" {
		t.Errorf("old login must not be attributed to later session, got %+v", sessions[1])
	}
	if sessions[2].RemoteIP != "203.0.113.10" {
		t.Errorf("tailscale session must be untouched, got %+v", sessions[2])
	}
}
