// Package activity collects read-only host activity for wall-view dashboards:
// active SSH sessions (Tailscale SSH and OpenSSH), running AI CLI processes,
// and recent SSH / sudo timeline events with secret masking.
//
// All collection is strictly read-only and degrades gracefully when optional
// tools (tailscale, journalctl) or log files are unavailable to the agent user.
package activity

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartpost/collector"
	"github.com/ishizakahiroshi/heartpost/collector/vps"
	"github.com/ishizakahiroshi/heartpost/internal/eventcap"
)

// DefaultAIProcessNames is the default list of AI CLI / agent executable names
// recognized when vps.Config.AIProcessNames is empty.
var DefaultAIProcessNames = []string{
	"claude",
	"codex",
	"gemini",
	"antigravity",
	"opencode",
	"aider",
	"goose",
	"hermes",
}

// Collector implements vps.Collector for live SSH, AI process, and sudo activity.
type Collector struct {
	// Test hooks (nil in production).
	nowFn       func() time.Time
	runCmdFn    func(ctx context.Context, name string, args ...string) ([]byte, error)
	readProcDir func() ([]procInfo, error)
}

// Name returns the collector key used in agent.toml [collectors.jobs].
func (c *Collector) Name() string { return "activity" }

// ActiveSession represents a live remote SSH session on the host.
type ActiveSession struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"` // "tailscale_ssh" | "sshd"
	PID        int      `json:"pid"`
	LocalUser  string   `json:"local_user"`
	RemoteUser string   `json:"remote_user,omitempty"`
	RemoteIP   string   `json:"remote_ip,omitempty"`
	RemoteHost string   `json:"remote_host,omitempty"`
	ElapsedSec int64    `json:"elapsed_sec,omitempty"`
	Commands   []string `json:"commands,omitempty"`
}

// AIProcess represents a running AI agent / CLI process on the host.
type AIProcess struct {
	PID        int     `json:"pid"`
	Name       string  `json:"name"`
	User       string  `json:"user"`
	ElapsedSec int64   `json:"elapsed_sec"`
	CPUPercent float64 `json:"cpu_percent,omitempty"`
	MemPercent float64 `json:"mem_percent,omitempty"`
	Summary    string  `json:"summary,omitempty"`
}

// Event represents a historical SSH login/logout or sudo command event.
type Event struct {
	TS         string `json:"ts"`
	Event      string `json:"event"` // "ssh_login" | "ssh_logout" | "sudo"
	User       string `json:"user,omitempty"`
	RemoteUser string `json:"remote_user,omitempty"`
	IP         string `json:"ip,omitempty"`
	Host       string `json:"host,omitempty"`
	TargetUser string `json:"target_user,omitempty"`
	Command    string `json:"command,omitempty"`
	Method     string `json:"method,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
}

// Summary holds compact counts derived from the snapshot and recent events.
type Summary struct {
	ActiveSSHSessions int   `json:"active_ssh_sessions"`
	ActiveAIProcesses int   `json:"active_ai_processes"`
	LongestAISec      int64 `json:"longest_ai_sec,omitempty"`
	SudoToday         int   `json:"sudo_today"`
}

// Result is the JSON payload emitted under collectors["activity"].
type Result struct {
	CollectedAt   string          `json:"collected_at"`
	Sessions      []ActiveSession `json:"sessions,omitempty"`
	AIProcesses   []AIProcess     `json:"ai_processes,omitempty"`
	Events        []Event         `json:"events,omitempty"`
	EventsDropped int             `json:"events_dropped,omitempty"`
	Summary       Summary         `json:"summary"`
}

type procInfo struct {
	PID        int
	PPID       int
	User       string
	ElapsedSec int64
	CPUPercent float64
	MemPercent float64
	Args       string
}

const (
	maxCommandsPerSession = 5
	maxCommandBytes       = 160
	maxEventsPerReport    = 200
)

// Collect satisfies vps.Collector.
func (c *Collector) Collect(cfg vps.Config) (interface{}, error) {
	return c.CollectContext(context.Background(), cfg)
}

// CollectContext collects active SSH sessions, running AI processes, and recent SSH/sudo events.
func (c *Collector) CollectContext(ctx context.Context, cfg vps.Config) (interface{}, error) {
	now := time.Now()
	if c.nowFn != nil {
		now = c.nowFn()
	}
	jst := collector.Location()
	nowLoc := now.In(jst)

	peers := c.loadTailscalePeers(ctx)

	var procs []procInfo
	var err error
	if c.readProcDir != nil {
		procs, err = c.readProcDir()
	} else {
		procs, err = c.listProcesses(ctx)
	}
	if err != nil {
		procs = nil
	}

	sessions := extractActiveSessions(procs, peers)
	aiNames := cfg.AIProcessNames
	if len(aiNames) == 0 {
		aiNames = DefaultAIProcessNames
	}
	aiProcs := extractAIProcesses(procs, aiNames)
	events := c.collectEvents(ctx, cfg, peers, jst)

	// Cap individual fields and overall events payload budget.
	for i := range events {
		events[i] = capEvent(events[i])
	}
	if len(events) > maxEventsPerReport {
		events = events[len(events)-maxEventsPerReport:]
	}
	events, dropped := eventcap.Newest(events, eventcap.EventsJSONBytes)

	var longestAI int64
	for _, p := range aiProcs {
		if p.ElapsedSec > longestAI {
			longestAI = p.ElapsedSec
		}
	}

	todayPrefix := nowLoc.Format("2006-01-02")
	sudoToday := 0
	for _, ev := range events {
		if ev.Event == "sudo" && strings.HasPrefix(ev.TS, todayPrefix) {
			sudoToday++
		}
	}

	return &Result{
		CollectedAt:   nowLoc.Format(time.RFC3339),
		Sessions:      sessions,
		AIProcesses:   aiProcs,
		Events:        events,
		EventsDropped: dropped,
		Summary: Summary{
			ActiveSSHSessions: len(sessions),
			ActiveAIProcesses: len(aiProcs),
			LongestAISec:      longestAI,
			SudoToday:         sudoToday,
		},
	}, nil
}

func (c *Collector) execCmd(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	if c.runCmdFn != nil {
		return c.runCmdFn(ctx, name, args...)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return exec.CommandContext(cctx, name, args...).Output()
}

type tailscaleStatusJSON struct {
	Peer map[string]struct {
		HostName     string   `json:"HostName"`
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
	} `json:"Peer"`
}

func (c *Collector) loadTailscalePeers(ctx context.Context) map[string]string {
	out, err := c.execCmd(ctx, 3*time.Second, "tailscale", "status", "--json")
	if err != nil || len(out) == 0 {
		return map[string]string{}
	}
	return parseTailscalePeers(out)
}

func parseTailscalePeers(raw []byte) map[string]string {
	var st tailscaleStatusJSON
	if err := json.Unmarshal(raw, &st); err != nil {
		return map[string]string{}
	}
	peers := make(map[string]string, len(st.Peer))
	for _, p := range st.Peer {
		name := strings.TrimSpace(p.HostName)
		if dns := strings.TrimSuffix(strings.TrimSpace(p.DNSName), "."); dns != "" {
			if idx := strings.IndexByte(dns, '.'); idx > 0 {
				name = dns[:idx]
			} else {
				name = dns
			}
		}
		if name == "" {
			continue
		}
		for _, ip := range p.TailscaleIPs {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				peers[ip] = name
			}
		}
	}
	return peers
}

func (c *Collector) listProcesses(ctx context.Context) ([]procInfo, error) {
	out, err := c.execCmd(ctx, 5*time.Second, "ps", "-eo", "pid=,ppid=,user:32=,etimes=,pcpu=,pmem=,args=")
	if err != nil {
		return nil, err
	}
	return parsePSOutput(string(out)), nil
}

func parsePSOutput(out string) []procInfo {
	var list []procInfo
	scanner := bufio.NewScanner(strings.NewReader(out))
	// Allow long command lines.
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil {
			continue
		}
		etimes, _ := strconv.ParseInt(fields[3], 10, 64)
		cpuPct, _ := strconv.ParseFloat(fields[4], 64)
		memPct, _ := strconv.ParseFloat(fields[5], 64)
		args := strings.Join(fields[6:], " ")
		list = append(list, procInfo{
			PID:        pid,
			PPID:       ppid,
			User:       fields[2],
			ElapsedSec: etimes,
			CPUPercent: cpuPct,
			MemPercent: memPct,
			Args:       args,
		})
	}
	return list
}

var (
	reTSFlagLocalUser  = regexp.MustCompile(`--local-user=([^\s]+)`)
	reTSFlagRemoteUser = regexp.MustCompile(`--remote-user=([^\s]+)`)
	reTSFlagRemoteIP   = regexp.MustCompile(`--remote-ip=([^\s]+)`)
	reSSHDProc         = regexp.MustCompile(`^(?:sshd|sshd-session):\s+([^\s@\[\]]+)(?:@([^\s]+))?(?:\s+\[([^\]]+)\])?`)
)

func extractActiveSessions(procs []procInfo, peers map[string]string) []ActiveSession {
	children := make(map[int][]procInfo, len(procs))
	for _, p := range procs {
		children[p.PPID] = append(children[p.PPID], p)
	}

	var sessions []ActiveSession
	for _, p := range procs {
		if strings.Contains(p.Args, "tailscaled be-child ssh") {
			localUser := extractFlag(reTSFlagLocalUser, p.Args)
			remoteUser := extractFlag(reTSFlagRemoteUser, p.Args)
			remoteIP := extractFlag(reTSFlagRemoteIP, p.Args)
			if localUser == "" {
				localUser = p.User
			}
			host := peers[remoteIP]
			cmds := collectChildCommands(p.PID, children, maxCommandsPerSession)
			sessions = append(sessions, ActiveSession{
				ID:         "ts-" + strconv.Itoa(p.PID),
				Kind:       "tailscale_ssh",
				PID:        p.PID,
				LocalUser:  localUser,
				RemoteUser: remoteUser,
				RemoteIP:   remoteIP,
				RemoteHost: host,
				ElapsedSec: p.ElapsedSec,
				Commands:   cmds,
			})
			continue
		}

		if m := reSSHDProc.FindStringSubmatch(p.Args); m != nil {
			// Skip OpenSSH master listener and non-session helper wrappers
			// (e.g. "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
			// "[priv]", "[net]", "[accepted]", "[rexec]"); capture interactive
			// pts / notty user sessions only.
			if strings.Contains(p.Args, "[listener]") || strings.Contains(p.Args, "[rexec]") || strings.Contains(p.Args, "[accepted]") {
				continue
			}
			tag := m[3]
			if tag == "priv" || tag == "net" || tag == "accepted" || tag == "listener" || tag == "rexec" {
				continue
			}
			localUser := m[1]
			if strings.Contains(localUser, "/") || strings.HasPrefix(localUser, "[") || strings.HasPrefix(localUser, "-") {
				continue
			}
			if localUser == "" {
				localUser = p.User
			}
			cmds := collectChildCommands(p.PID, children, maxCommandsPerSession)
			sessions = append(sessions, ActiveSession{
				ID:         "sshd-" + strconv.Itoa(p.PID),
				Kind:       "sshd",
				PID:        p.PID,
				LocalUser:  localUser,
				ElapsedSec: p.ElapsedSec,
				Commands:   cmds,
			})
		}
	}

	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].ElapsedSec != sessions[j].ElapsedSec {
			return sessions[i].ElapsedSec > sessions[j].ElapsedSec
		}
		return sessions[i].PID < sessions[j].PID
	})
	return sessions
}

func extractFlag(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func collectChildCommands(rootPID int, children map[int][]procInfo, limit int) []string {
	var out []string
	var walk func(pid int, depth int)
	walk = func(pid int, depth int) {
		if depth > 4 || len(out) >= limit {
			return
		}
		kids := children[pid]
		for _, k := range kids {
			if len(out) >= limit {
				return
			}
			cmd := strings.TrimSpace(MaskSecrets(k.Args))
			if cmd != "" && !isNoiseCommand(cmd) {
				cmd, _ = eventcap.Truncate(cmd, maxCommandBytes)
				out = append(out, cmd)
			}
			walk(k.PID, depth+1)
		}
	}
	walk(rootPID, 0)
	return out
}

func isNoiseCommand(cmd string) bool {
	base := firstTokenBase(cmd)
	switch base {
	case "ps", "heartpost-agent":
		return true
	}
	return false
}

func firstTokenBase(cmd string) string {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return ""
	}
	tok := strings.TrimPrefix(fields[0], "-")
	return strings.ToLower(filepath.Base(tok))
}

func extractAIProcesses(procs []procInfo, patterns []string) []AIProcess {
	normPatterns := make([]string, 0, len(patterns))
	for _, pat := range patterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p != "" {
			normPatterns = append(normPatterns, p)
		}
	}
	if len(normPatterns) == 0 {
		return nil
	}

	var out []AIProcess
	for _, p := range procs {
		matched := matchAIProcess(p.Args, normPatterns)
		if matched == "" {
			continue
		}
		summary := strings.TrimSpace(MaskSecrets(p.Args))
		summary, _ = eventcap.Truncate(summary, maxCommandBytes)
		out = append(out, AIProcess{
			PID:        p.PID,
			Name:       matched,
			User:       p.User,
			ElapsedSec: p.ElapsedSec,
			CPUPercent: p.CPUPercent,
			MemPercent: p.MemPercent,
			Summary:    summary,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].ElapsedSec != out[j].ElapsedSec {
			return out[i].ElapsedSec > out[j].ElapsedSec
		}
		return out[i].PID < out[j].PID
	})
	return out
}

func matchAIProcess(args string, patterns []string) string {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return ""
	}
	base0 := strings.ToLower(filepath.Base(strings.TrimPrefix(fields[0], "-")))
	// Ignore shells/wrappers running grep or heartpost-agent itself.
	if base0 == "heartpost-agent" || base0 == "grep" || base0 == "rg" {
		return ""
	}
	for _, pat := range patterns {
		if base0 == pat || strings.HasPrefix(base0, pat+"-") {
			return pat
		}
	}
	// Check runtime wrappers like node / python / bun executing an AI CLI script.
	if base0 == "node" || base0 == "bun" || base0 == "python" || base0 == "python3" {
		for _, tok := range fields[1:min(len(fields), 4)] {
			if strings.HasPrefix(tok, "-") {
				continue
			}
			b := strings.ToLower(filepath.Base(tok))
			for _, pat := range patterns {
				if b == pat || b == pat+".js" || b == pat+".mjs" || b == pat+".py" || strings.Contains(strings.ToLower(tok), "/"+pat+"/") {
					return pat
				}
			}
		}
	}
	return ""
}

func (c *Collector) collectEvents(ctx context.Context, cfg vps.Config, peers map[string]string, loc *time.Location) []Event {
	var all []Event
	seen := make(map[string]struct{})
	add := func(ev Event) {
		if ev.Host == "" && ev.IP != "" {
			ev.Host = peers[ev.IP]
		}
		key := ev.TS + "|" + ev.Event + "|" + ev.User + "|" + ev.IP + "|" + ev.Command
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		all = append(all, ev)
	}

	// 1. Try journalctl (works without root when user is in systemd-journal/adm, or returns empty).
	out, err := c.execCmd(ctx, 4*time.Second,
		"journalctl", "-q", "--no-pager", "-o", "short-iso", "--since", "24 hours ago", "-n", "400",
		"_SYSTEMD_UNIT=tailscaled.service", "+", "_COMM=sudo", "+", "_COMM=sshd")
	if err == nil && len(out) > 0 {
		for _, ev := range parseEventLines(string(out), loc) {
			add(ev)
		}
	}

	// 2. Supplement from auth.log when configured and readable.
	if cfg.Paths.AuthLog != "" {
		if raw, err := readTailFile(cfg.Paths.AuthLog, 256*1024); err == nil && len(raw) > 0 {
			for _, ev := range parseEventLines(string(raw), loc) {
				add(ev)
			}
		}
	}

	sort.Slice(all, func(i, j int) bool {
		return all[i].TS < all[j].TS
	})
	return all
}

func readTailFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size > maxBytes {
		if _, err := f.Seek(size-maxBytes, 0); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, min(size, maxBytes))
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return nil, err
	}
	return buf[:n], nil
}

var (
	// Matches journalctl -o short-iso and Ubuntu rsyslog RFC3339 timestamps.
	reIsoLine = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+\S+\s+(\S+?)(?:\[\d+\])?:\s+(.+)$`)

	// Tailscale SSH audit login:
	// audit: SSH login: user=pc-admin uid=1001 from=203.0.113.10 ts_user=alice@example.com node=workstation-1.tailnet.ts.net.
	reTSAuditLogin = regexp.MustCompile(`audit:\s+SSH login:\s+user=(\S+)\s+uid=\d+\s+from=(\S+)\s+ts_user=(\S+)(?:\s+node=(\S+))?`)
	// Tailscale SSH session complete (best-effort logout marker if IP/user present in line).
	reTSAccept = regexp.MustCompile(`handling new SSH connection from (\S+) \(([^)]+)\) to ssh-user "([^"]+)"`)

	// OpenSSH accepted / disconnected
	reSSHDAccepted     = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`)
	reSSHDDisconnected = regexp.MustCompile(`^Disconnected from (?:user (\S+) )?(\S+) port \d+`)

	// sudo command line:
	// alice : PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status foo
	reSudoCmd = regexp.MustCompile(`^\s*(\S+)\s*:\s+.*?USER=([^\s;]+)\s*;\s*COMMAND=(.+)$`)
)

func parseEventLines(text string, loc *time.Location) []Event {
	var out []Event
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		ev, ok := parseEventLine(scanner.Text(), loc)
		if ok {
			out = append(out, ev)
		}
	}
	return out
}

func parseEventLine(line string, loc *time.Location) (Event, bool) {
	m := reIsoLine.FindStringSubmatch(line)
	if m == nil {
		return Event{}, false
	}
	ts, ok := normalizeTS(m[1], loc)
	if !ok {
		return Event{}, false
	}
	proc, msg := strings.ToLower(m[2]), m[3]

	if strings.Contains(proc, "tailscaled") {
		if sub := reTSAuditLogin.FindStringSubmatch(msg); sub != nil {
			host := shortNodeName(sub[4])
			return Event{
				TS:         ts,
				Event:      "ssh_login",
				User:       sub[1],
				IP:         sub[2],
				RemoteUser: sub[3],
				Host:       host,
				Method:     "tailscale",
			}, true
		}
		if sub := reTSAccept.FindStringSubmatch(msg); sub != nil {
			return Event{
				TS:         ts,
				Event:      "ssh_login",
				User:       sub[3],
				IP:         sub[2],
				RemoteUser: sub[1],
				Method:     "tailscale",
			}, true
		}
		return Event{}, false
	}

	if strings.Contains(proc, "sshd") {
		if sub := reSSHDAccepted.FindStringSubmatch(msg); sub != nil {
			return Event{
				TS:     ts,
				Event:  "ssh_login",
				Method: sub[1],
				User:   sub[2],
				IP:     sub[3],
			}, true
		}
		if sub := reSSHDDisconnected.FindStringSubmatch(msg); sub != nil && !strings.Contains(msg, "authenticating") {
			return Event{
				TS:    ts,
				Event: "ssh_logout",
				User:  sub[1],
				IP:    sub[2],
			}, true
		}
		return Event{}, false
	}

	if strings.Contains(proc, "sudo") {
		if sub := reSudoCmd.FindStringSubmatch(msg); sub != nil {
			cmd := strings.TrimSpace(MaskSecrets(sub[3]))
			cmd, trunc := eventcap.Truncate(cmd, maxCommandBytes)
			return Event{
				TS:         ts,
				Event:      "sudo",
				User:       sub[1],
				TargetUser: sub[2],
				Command:    cmd,
				Truncated:  trunc,
			}, true
		}
	}
	return Event{}, false
}

func shortNodeName(node string) string {
	node = strings.TrimSuffix(strings.TrimSpace(node), ".")
	if node == "" {
		return ""
	}
	if idx := strings.IndexByte(node, '.'); idx > 0 {
		return node[:idx]
	}
	return node
}

func normalizeTS(raw string, loc *time.Location) (string, bool) {
	// journalctl short-iso emits +0900 (without colon); normalize to +09:00.
	if len(raw) >= 5 {
		tail := raw[len(raw)-5:]
		if (tail[0] == '+' || tail[0] == '-') && tail[3] != ':' {
			raw = raw[:len(raw)-2] + ":" + raw[len(raw)-2:]
		}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			if loc != nil {
				t = t.In(loc)
			}
			return t.Format(time.RFC3339), true
		}
	}
	return "", false
}

var (
	reSecretKV      = regexp.MustCompile(`(?i)\b((?:pass(?:word)?|passwd|token|secret|api[_-]?key|access[_-]?key|auth(?:orization)?)[a-z0-9_-]*\s*[=:]\s*)([^\s'"]+)`)
	reBearerHeader  = regexp.MustCompile(`(?i)\b((?:Authorization\s*:\s*)?Bearer\s+)([A-Za-z0-9._~+/-]+=*)`)
	reURLCreds      = regexp.MustCompile(`(://)([^/\s@:]+:[^/\s@]+)(@)`)
	reKnownPrefixes = regexp.MustCompile(`\b((?:sk|ghp|gho|ghu|ghs|ghr|tk|glpat|xoxb|xoxp|AIza)[A-Za-z0-9_-]{8,})\b`)
)

// MaskSecrets redacts secret-like tokens, passwords, and URL credentials from command lines.
func MaskSecrets(s string) string {
	s = reURLCreds.ReplaceAllString(s, `${1}***${3}`)
	s = reBearerHeader.ReplaceAllString(s, `${1}***`)
	// Avoid replacing the "Bearer" word itself when already handled above.
	s = reSecretKV.ReplaceAllStringFunc(s, func(match string) string {
		sub := reSecretKV.FindStringSubmatch(match)
		if len(sub) == 3 && strings.EqualFold(sub[2], "Bearer") {
			return match
		}
		return sub[1] + "***"
	})
	s = reKnownPrefixes.ReplaceAllString(s, `***`)
	return s
}

func capEvent(ev Event) Event {
	for _, field := range []*string{&ev.User, &ev.RemoteUser, &ev.IP, &ev.Host, &ev.TargetUser, &ev.Command, &ev.Method} {
		var cut bool
		*field, cut = eventcap.Truncate(*field, eventcap.FieldBytes)
		ev.Truncated = ev.Truncated || cut
	}
	return ev
}
