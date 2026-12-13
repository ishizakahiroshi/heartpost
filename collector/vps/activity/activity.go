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
	"math"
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
	PID         int     `json:"pid"`
	Name        string  `json:"name"`
	User        string  `json:"user"`
	ElapsedSec  int64   `json:"elapsed_sec"`
	CPUPercent  float64 `json:"cpu_percent,omitempty"`
	MemPercent  float64 `json:"mem_percent,omitempty"`
	RSSMB       float64 `json:"rss_mb,omitempty"`
	TotalRSSMB  float64 `json:"total_rss_mb,omitempty"`
	CPUTimeSec  int64   `json:"cpu_time_sec,omitempty"`
	CPUDeltaSec int64   `json:"cpu_delta_sec,omitempty"`
	IdleSec     int64   `json:"idle_sec,omitempty"`
	State       string  `json:"state,omitempty"`  // "active" | "idle" | "stale_idle" | "bridge"
	Role        string  `json:"role,omitempty"`   // "interactive" | "bridge" | "background"
	Origin      string  `json:"origin,omitempty"` // "tty:pts/2" | "tmux:rc" | "ssh:pts/1" | "background"
	ChildCount  int     `json:"child_count,omitempty"`
	Summary     string  `json:"summary,omitempty"`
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
	ActiveSSHSessions int     `json:"active_ssh_sessions"`
	ActiveAIProcesses int     `json:"active_ai_processes"`
	LongestAISec      int64   `json:"longest_ai_sec,omitempty"`
	TotalAIRSSMB      float64 `json:"total_ai_rss_mb,omitempty"`
	WorkingAICount    int     `json:"working_ai_count,omitempty"`
	StaleIdleAICount  int     `json:"stale_idle_ai_count,omitempty"`
	BridgeAICount     int     `json:"bridge_ai_count,omitempty"`
	SudoToday         int     `json:"sudo_today"`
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
	TTY        string
	ElapsedSec int64
	CPUTimeSec int64
	RSSKiB     int64
	CPUPercent float64
	MemPercent float64
	Args       string
}

const (
	maxCommandsPerSession = 5
	maxCommandBytes       = 160
	maxEventsPerReport    = 200
	staleIdleThresholdSec = 1800 // 30 minutes observed without CPU progress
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
	prevState := loadActivityState(cfg.Paths.DataDir)
	aiProcs, nextState := extractAIProcesses(procs, aiNames, now.Unix(), prevState)
	if cfg.Paths.DataDir != "" {
		saveActivityState(cfg.Paths.DataDir, nextState)
	}
	events := c.collectEvents(ctx, cfg, peers, jst)
	enrichSSHDSessionRemote(sessions, events, peers, now)

	// Cap individual fields and overall events payload budget.
	for i := range events {
		events[i] = capEvent(events[i])
	}
	if len(events) > maxEventsPerReport {
		events = events[len(events)-maxEventsPerReport:]
	}
	events, dropped := eventcap.Newest(events, eventcap.EventsJSONBytes)

	var longestAI int64
	var totalAIRSS float64
	workingAI := 0
	staleIdleAI := 0
	bridgeAI := 0
	for _, p := range aiProcs {
		if p.Role != "bridge" && p.ElapsedSec > longestAI {
			longestAI = p.ElapsedSec
		}
		if p.TotalRSSMB > 0 {
			totalAIRSS += p.TotalRSSMB
		} else {
			totalAIRSS += p.RSSMB
		}
		if p.State == "active" {
			workingAI++
		}
		if p.State == "stale_idle" {
			staleIdleAI++
		}
		if p.Role == "bridge" {
			bridgeAI++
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
			TotalAIRSSMB:      round1(totalAIRSS),
			WorkingAICount:    workingAI,
			StaleIdleAICount:  staleIdleAI,
			BridgeAICount:     bridgeAI,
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
	out, err := c.execCmd(ctx, 5*time.Second, "ps", "-eo", "pid=,ppid=,user:32=,tty=,etimes=,cputimes=,rss=,pcpu=,pmem=,args=")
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
		if len(fields) < 10 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil {
			continue
		}
		etimes, _ := strconv.ParseInt(fields[4], 10, 64)
		cputimes, _ := strconv.ParseInt(fields[5], 10, 64)
		rssKiB, _ := strconv.ParseInt(fields[6], 10, 64)
		cpuPct, _ := strconv.ParseFloat(fields[7], 64)
		memPct, _ := strconv.ParseFloat(fields[8], 64)
		args := strings.Join(fields[9:], " ")
		list = append(list, procInfo{
			PID:        pid,
			PPID:       ppid,
			User:       fields[2],
			TTY:        fields[3],
			ElapsedSec: etimes,
			CPUTimeSec: cputimes,
			RSSKiB:     rssKiB,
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

// enrichSSHDSessionRemote fills RemoteIP/RemoteHost for live OpenSSH sessions.
//
// The sshd process title ("sshd: user@notty") carries no source address, so
// extractActiveSessions can only record the local user. Without a source,
// wall-view known-device matching that requires device+user can never match
// a live OpenSSH session and it is reported as an unknown device. The journal
// "Accepted ... for user from IP" event for the same user, timestamped just
// before the session process started, identifies the source. Only events
// close to the session start are used, so an old login from another address
// is never attributed to a later session.
func enrichSSHDSessionRemote(sessions []ActiveSession, events []Event, peers map[string]string, now time.Time) {
	for i := range sessions {
		sess := &sessions[i]
		if sess.Kind != "sshd" || sess.RemoteIP != "" || sess.LocalUser == "" {
			continue
		}
		sessionStart := now.Add(-time.Duration(sess.ElapsedSec) * time.Second)
		var best *Event
		bestDiff := time.Duration(1<<62 - 1)
		for j := range events {
			ev := &events[j]
			if ev.Event != "ssh_login" || ev.IP == "" || ev.User != sess.LocalUser {
				continue
			}
			ts, err := time.Parse(time.RFC3339, ev.TS)
			if err != nil {
				continue
			}
			// Accepted is logged during authentication, shortly before the
			// session process appears. Allow a small clock/process skew on
			// either side, but nothing that could be a different login.
			diff := sessionStart.Sub(ts)
			if diff < -2*time.Minute || diff > 5*time.Minute {
				continue
			}
			if diff < 0 {
				diff = -diff
			}
			if diff < bestDiff {
				best = ev
				bestDiff = diff
			}
		}
		if best == nil {
			continue
		}
		sess.RemoteIP = best.IP
		sess.RemoteHost = best.Host
		if sess.RemoteHost == "" {
			sess.RemoteHost = peers[best.IP]
		}
	}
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

type aiStateEntry struct {
	PID          int   `json:"pid"`
	StartApprox  int64 `json:"start_approx"`
	LastCPUSec   int64 `json:"last_cpu_sec"`
	LastActiveAt int64 `json:"last_active_at"`
	LastSeenAt   int64 `json:"last_seen_at"`
}

type activityStateFile struct {
	UpdatedAt int64                `json:"updated_at"`
	AI        map[int]aiStateEntry `json:"ai"`
}

func loadActivityState(dataDir string) map[int]aiStateEntry {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	path := filepath.Join(filepath.Clean(dataDir), "activity_state.json")
	raw, err := os.ReadFile(path) // #nosec G304 -- agent-controlled data_dir path
	if err != nil {
		return nil
	}
	var st activityStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil
	}
	return st.AI
}

func saveActivityState(dataDir string, entries map[int]aiStateEntry) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	cleanDir := filepath.Clean(dataDir)
	if err := os.MkdirAll(cleanDir, 0750); err != nil {
		return
	}
	payload, err := json.Marshal(activityStateFile{
		UpdatedAt: time.Now().Unix(),
		AI:        entries,
	})
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(cleanDir, "activity_state_*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return
	}
	_ = os.Chmod(tmpPath, 0600)
	target := filepath.Join(cleanDir, "activity_state.json")
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
	}
}

var reTmuxSessionName = regexp.MustCompile(`(?:^|\s)-s\s+([A-Za-z0-9_.-]{1,24})`)

func detectProcessOrigin(p procInfo, byPID map[int]procInfo) string {
	cur := p
	for depth := 0; depth < 10; depth++ {
		parent, ok := byPID[cur.PPID]
		if !ok || parent.PID == cur.PID {
			break
		}
		if strings.Contains(parent.Args, "tailscaled be-child ssh") || reSSHDProc.MatchString(parent.Args) {
			if p.TTY != "" && p.TTY != "?" {
				return "ssh:" + p.TTY
			}
			return "ssh"
		}
		pBase := firstTokenBase(parent.Args)
		if pBase == "tmux" || strings.HasPrefix(pBase, "tmux:") {
			if m := reTmuxSessionName.FindStringSubmatch(parent.Args); len(m) == 2 {
				return "tmux:" + m[1]
			}
			return "tmux"
		}
		cur = parent
	}
	if p.TTY != "" && p.TTY != "?" {
		return "tty:" + p.TTY
	}
	return "background"
}

func classifyAIRole(p procInfo, origin string) string {
	low := strings.ToLower(p.Args)
	if strings.Contains(low, "remote-control") || strings.Contains(low, "bridge-spawn") {
		return "bridge"
	}
	if strings.HasPrefix(origin, "tty:") || strings.HasPrefix(origin, "ssh") || strings.HasPrefix(origin, "tmux") {
		return "interactive"
	}
	return "background"
}

func extractAIProcesses(procs []procInfo, patterns []string, nowUnix int64, prevState map[int]aiStateEntry) ([]AIProcess, map[int]aiStateEntry) {
	normPatterns := make([]string, 0, len(patterns))
	for _, pat := range patterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p != "" {
			normPatterns = append(normPatterns, p)
		}
	}
	if len(normPatterns) == 0 {
		return nil, map[int]aiStateEntry{}
	}

	byPID := make(map[int]procInfo, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	type aiMatch struct {
		proc   procInfo
		name   string
		origin string
		role   string
	}
	matched := make(map[int]*aiMatch)
	order := make([]int, 0)
	for _, p := range procs {
		name := matchAIProcess(p.Args, normPatterns)
		if name == "" {
			continue
		}
		origin := detectProcessOrigin(p, byPID)
		role := classifyAIRole(p, origin)
		matched[p.PID] = &aiMatch{proc: p, name: name, origin: origin, role: role}
		order = append(order, p.PID)
	}

	// Group worker children spawned under a bridge parent (e.g. claude remote-control)
	// so the dashboard displays one resident bridge entry with child count & total RSS.
	type aiAgg struct {
		root        *aiMatch
		childCount  int
		totalRSSKiB int64
		totalCPUSec int64
		totalMemPct float64
		maxCPUPct   float64
	}
	aggs := make(map[int]*aiAgg)
	folded := make(map[int]bool)

	findBridgeAncestor := func(pid int) int {
		curPID := pid
		for depth := 0; depth < 6; depth++ {
			cur, ok := byPID[curPID]
			if !ok || cur.PPID == cur.PID {
				break
			}
			if anc, ok := matched[cur.PPID]; ok && anc.role == "bridge" {
				return anc.proc.PID
			}
			curPID = cur.PPID
		}
		return 0
	}

	for _, pid := range order {
		m := matched[pid]
		if ancPID := findBridgeAncestor(pid); ancPID != 0 {
			folded[pid] = true
			continue
		}
		aggs[pid] = &aiAgg{
			root:        m,
			totalRSSKiB: m.proc.RSSKiB,
			totalCPUSec: m.proc.CPUTimeSec,
			totalMemPct: m.proc.MemPercent,
			maxCPUPct:   m.proc.CPUPercent,
		}
	}
	for _, pid := range order {
		if !folded[pid] {
			continue
		}
		m := matched[pid]
		ancPID := findBridgeAncestor(pid)
		if agg, ok := aggs[ancPID]; ok {
			agg.childCount++
			agg.totalRSSKiB += m.proc.RSSKiB
			agg.totalCPUSec += m.proc.CPUTimeSec
			agg.totalMemPct += m.proc.MemPercent
			if m.proc.CPUPercent > agg.maxCPUPct {
				agg.maxCPUPct = m.proc.CPUPercent
			}
		}
	}

	nextState := make(map[int]aiStateEntry, len(aggs))
	out := make([]AIProcess, 0, len(aggs))
	for _, pid := range order {
		agg, ok := aggs[pid]
		if !ok {
			continue
		}
		p := agg.root.proc
		startApprox := nowUnix - p.ElapsedSec
		var cpuDelta int64
		lastActiveAt := nowUnix
		if prev, ok := prevState[p.PID]; ok && absInt64(prev.StartApprox-startApprox) <= 15 {
			if agg.totalCPUSec > prev.LastCPUSec {
				cpuDelta = agg.totalCPUSec - prev.LastCPUSec
			}
			if cpuDelta >= 1 || agg.maxCPUPct >= 2.0 {
				lastActiveAt = nowUnix
			} else if prev.LastActiveAt > 0 {
				lastActiveAt = prev.LastActiveAt
			}
		} else if agg.maxCPUPct >= 2.0 {
			lastActiveAt = nowUnix
		}

		idleSec := nowUnix - lastActiveAt
		if idleSec < 0 {
			idleSec = 0
		}

		state := "idle"
		switch {
		case cpuDelta >= 1 || agg.maxCPUPct >= 2.0:
			state = "active"
		case agg.root.role == "bridge":
			state = "bridge"
		case idleSec >= staleIdleThresholdSec:
			state = "stale_idle"
		}

		nextState[p.PID] = aiStateEntry{
			PID:          p.PID,
			StartApprox:  startApprox,
			LastCPUSec:   agg.totalCPUSec,
			LastActiveAt: lastActiveAt,
			LastSeenAt:   nowUnix,
		}

		summary := strings.TrimSpace(MaskSecrets(p.Args))
		summary, _ = eventcap.Truncate(summary, maxCommandBytes)
		rssMB := round1(float64(p.RSSKiB) / 1024.0)
		totalRSSMB := round1(float64(agg.totalRSSKiB) / 1024.0)
		out = append(out, AIProcess{
			PID:         p.PID,
			Name:        agg.root.name,
			User:        p.User,
			ElapsedSec:  p.ElapsedSec,
			CPUPercent:  round1(agg.maxCPUPct),
			MemPercent:  round1(agg.totalMemPct),
			RSSMB:       rssMB,
			TotalRSSMB:  totalRSSMB,
			CPUTimeSec:  agg.totalCPUSec,
			CPUDeltaSec: cpuDelta,
			IdleSec:     idleSec,
			State:       state,
			Role:        agg.root.role,
			Origin:      agg.root.origin,
			ChildCount:  agg.childCount,
			Summary:     summary,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].ElapsedSec != out[j].ElapsedSec {
			return out[i].ElapsedSec > out[j].ElapsedSec
		}
		return out[i].PID < out[j].PID
	})
	return out, nextState
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func matchAIProcess(args string, patterns []string) string {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return ""
	}
	raw0 := strings.TrimPrefix(fields[0], "-")
	low0 := strings.ToLower(raw0)
	base0 := strings.ToLower(filepath.Base(raw0))
	// Ignore shells/wrappers running grep, tmux launchers, or heartpost-agent itself.
	if base0 == "heartpost-agent" || base0 == "grep" || base0 == "rg" || base0 == "tmux" || base0 == "chrome-native-host" {
		return ""
	}
	for _, pat := range patterns {
		if base0 == pat || strings.HasPrefix(base0, pat+"-") {
			return pat
		}
		// Match versioned agent binaries such as .../.local/share/claude/versions/2.1.346
		if strings.Contains(low0, "/"+pat+"/versions/") {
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
