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
		"100 1 root 3600 0.1 0.2 /usr/sbin/tailscaled",
		"150 1 root 99999 0.0 0.1 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		"151 150 root 5 0.0 0.1 sshd: [accepted]",
		"200 100 ops 900 0.0 0.1 /usr/sbin/tailscaled be-child ssh --local-user=ops --remote-user=alice@example.com --remote-ip=203.0.113.10",
		"201 200 ops 890 0.0 0.1 -bash",
		"202 201 ops 120 1.5 2.4 /usr/local/bin/claude --project demo --api_key=dontleakthis",
		"299 150 root 600 0.0 0.1 sshd: alice [priv]",
		"300 299 alice 600 0.0 0.1 sshd: alice@pts/1",
		"301 300 alice 590 0.0 0.1 -bash",
		"302 301 alice 30 0.5 1.0 node /opt/tools/codex/codex.js review",
		"400 1 bob 10 0.0 0.1 grep claude /var/log/syslog",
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
