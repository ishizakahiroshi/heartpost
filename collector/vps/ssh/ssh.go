// ssh パッケージは /var/log/auth.log をパースして logs/ssh.jsonl に追記する。
// 実機フォーマット（Ubuntu 24.x):
//
//	2026-04-21T01:08:24.607912+09:00 hostname sshd[PID]: Accepted publickey for USER from IP port PORT ssh2: ...
//	2026-04-21T01:08:24.580914+09:00 hostname sshd[PID]: Accepted key ED25519 SHA256:... found at /path:1
//	2026-04-21T01:08:30.000000+09:00 hostname sshd[PID]: Failed password for USER from IP port PORT ssh2
//	2026-04-21T01:08:30.000000+09:00 hostname sshd[PID]: Invalid user USER from IP port PORT
package ssh

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartpost/collector"
	"github.com/ishizakahiroshi/heartpost/collector/vps"
	"github.com/ishizakahiroshi/heartpost/internal/eventcap"
)

type Collector struct{}

func (c *Collector) Name() string { return "ssh" }

// SSHEvent は ssh.jsonl の1レコード
type SSHEvent struct {
	TS     string `json:"ts"`
	Event  string `json:"event"`
	User   string `json:"user"`
	IP     string `json:"ip"`
	Port   string `json:"port"`
	Method string `json:"method"`
	// Truncated は報告に載せるときに接続元が決める文字列を eventcap.FieldBytes で
	// 切ったとき true。ssh.jsonl には切る前の値を残す（重複判定のキーを変えないため）。
	Truncated bool `json:"truncated,omitempty"`
}

// CollectResult は Monitor へ送るサマリー
type CollectResult struct {
	NewEvents int        `json:"new_events"`
	JsonlPath string     `json:"jsonl_path"`
	Events    []SSHEvent `json:"events,omitempty"`
	// EventsDropped は大きさの予算（eventcap.EventsJSONBytes）を超えたため
	// 報告に載せなかった古い新規イベントの件数。ssh.jsonl には残る。
	EventsDropped int `json:"events_dropped,omitempty"`

	commit func() error
}

var (
	// 2026-04-21T01:08:24.607912+09:00 hostname sshd[PID]: ...
	reTimestamp = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+[+-]\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(.+)$`)

	// Accepted publickey for USER from IP port PORT
	reAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	// Failed password for USER from IP port PORT
	reFailed = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)`)
	// Invalid user USER from IP port PORT
	reInvalid = regexp.MustCompile(`^Invalid user (\S+) from (\S+) port (\d+)`)
	// Disconnected from IP port PORT
	reDisconnect = regexp.MustCompile(`^Disconnected from (?:invalid user \S+ )?(\S+) port (\d+)`)
)

func (c *Collector) Collect(cfg vps.Config) (interface{}, error) {
	// auth_log が空なら取得対象なし（設定例の説明どおり、エラーにしない）。
	if cfg.Paths.AuthLog == "" {
		return nil, nil
	}
	// data_dir が空だと作業ディレクトリの下に logs/ を作ってしまい、systemd では
	// 書けずに理由の分からない失敗になる。http_outcome と同じく、理由を出して止める。
	if cfg.Paths.DataDir == "" {
		return nil, fmt.Errorf("ssh: paths.data_dir is required")
	}
	maxLines := cfg.Rules.AuthLogLines
	if maxLines <= 0 {
		maxLines = vps.DefaultLogLines
	}
	jsonlPath := filepath.Join(cfg.Paths.DataDir, "logs", "ssh.jsonl")
	if err := os.MkdirAll(filepath.Dir(jsonlPath), 0755); err != nil {
		return nil, fmt.Errorf("mkdir logs: %w", err)
	}

	// jsonl tail+seen+append+rotate の共通フローはテンプレートに委譲し、
	// ここは ParseLine / SeenKey の差分だけ渡す（C3: jsonl-collector-pattern-duplication）。
	jst := collector.Location()
	tmpl := &collector.JSONLLogCollector[SSHEvent]{
		JSONLPath: jsonlPath,
		ParseLine: func(line string) (SSHEvent, bool) { return parseLine(line, jst) },
		SeenKey:   seenKey,
		// 同じ秒・同じ送信元の別の試行（並列の総当たり）は同じキーになるので、回数で数える。
		CountDuplicates: true,
	}

	batch := tmpl.NewBatch()
	events, err := batch.Read(cfg.Paths.AuthLog, maxLines)
	if err != nil {
		return nil, fmt.Errorf("parse auth.log: %w", err)
	}
	commit, err := batch.Settle()
	if err != nil {
		return nil, fmt.Errorf("record ssh.jsonl: %w", err)
	}

	newEvents := len(events)
	capped := make([]SSHEvent, len(events))
	for i, ev := range events {
		capped[i] = capEvent(ev)
	}
	capped, dropped := eventcap.Newest(capped, eventcap.EventsJSONBytes)

	return &CollectResult{
		NewEvents:     newEvents,
		JsonlPath:     jsonlPath,
		Events:        capped,
		EventsDropped: dropped,
		commit:        commit,
	}, nil
}

var _ collector.Committer = (*CollectResult)(nil)

// Commit は、送信の後まで延ばした ssh.jsonl への記録を確定する（collector.Committer）。
// 延ばしていなければ何もしない。
func (r *CollectResult) Commit() error {
	if r == nil || r.commit == nil {
		return nil
	}
	commit := r.commit
	r.commit = nil
	return commit()
}

// capEvent は報告に載せる値だけを切る。接続元が決められる長い利用者名などで
// 報告が monitor の上限を超えないようにするため。
func capEvent(ev SSHEvent) SSHEvent {
	for _, field := range []*string{&ev.User, &ev.IP, &ev.Port, &ev.Method} {
		var cut bool
		*field, cut = eventcap.Truncate(*field, eventcap.FieldBytes)
		ev.Truncated = ev.Truncated || cut
	}
	return ev
}

func seenKey(ev SSHEvent) string {
	return ev.TS + "|" + ev.IP + "|" + ev.Event
}

// parseLine は1行をパースして SSHEvent に変換する
func parseLine(line string, jst *time.Location) (SSHEvent, bool) {
	m := reTimestamp.FindStringSubmatch(line)
	if m == nil {
		return SSHEvent{}, false
	}
	rawTS, msg := m[1], m[2]

	// RFC3339 に正規化
	t, err := time.Parse("2006-01-02T15:04:05.999999999-07:00", rawTS)
	if err != nil {
		t, err = time.Parse("2006-01-02T15:04:05.999999999+07:00", rawTS)
		if err != nil {
			return SSHEvent{}, false
		}
	}
	ts := t.In(jst).Format(time.RFC3339)

	if sub := reAccepted.FindStringSubmatch(msg); sub != nil {
		return SSHEvent{TS: ts, Event: "accepted", Method: sub[1], User: sub[2], IP: sub[3], Port: sub[4]}, true
	}
	if sub := reFailed.FindStringSubmatch(msg); sub != nil {
		return SSHEvent{TS: ts, Event: "failed", Method: sub[1], User: sub[2], IP: sub[3], Port: sub[4]}, true
	}
	if sub := reInvalid.FindStringSubmatch(msg); sub != nil {
		return SSHEvent{TS: ts, Event: "invalid_user", User: sub[1], IP: sub[2], Port: sub[3], Method: ""}, true
	}
	if sub := reDisconnect.FindStringSubmatch(msg); sub != nil {
		if !strings.Contains(msg, "authenticating") {
			return SSHEvent{TS: ts, Event: "disconnect", IP: sub[1], Port: sub[2]}, true
		}
	}
	return SSHEvent{}, false
}
