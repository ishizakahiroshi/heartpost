package honeypotserver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ishizakahiroshi/heartpost/collector"
	"github.com/ishizakahiroshi/heartpost/internal/eventcap"
)

const Schema = "honeypot.v1"

type Config struct {
	Listen         string
	JSONLPath      string
	MaxBodyBytes   int64
	AllowedHeaders []string
	IgnorePaths    []string
	// TrustForwardedFor が false（既定）のとき、記録する送信元 IP は TCP の接続元だけ。
	// true のときは、接続元がループバック（同じホストのリバースプロキシ）の場合に限り、
	// 最後の X-Forwarded-For 行の最後の値（前段のプロキシが足した値）を使う。
	// X-Real-IP は見ない。どちらも core/receiver と同じ決まり。
	TrustForwardedFor bool
}

type Event struct {
	Schema        string            `json:"schema"`
	TS            string            `json:"ts"`
	IP            string            `json:"ip"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Query         string            `json:"query"`
	Trigger       string            `json:"trigger"`
	Headers       map[string]string `json:"headers,omitempty"`
	PostBody      string            `json:"post_body,omitempty"`
	IsWhitelisted bool              `json:"is_whitelisted"`
	DedupeKey     string            `json:"dedupe_key"`
	// Truncated is true when the method, path, query or a kept header value was
	// cut to maxValueBytes before the event was written.
	Truncated bool `json:"truncated,omitempty"`
}

// maxValueBytes bounds each requester-controlled value (method, path, query and
// kept header values) in a stored event, so that one request cannot write a
// JSONL line too long for the honeypot collector to read. The body is bounded
// separately by Config.MaxBodyBytes.
const maxValueBytes = 4096

func capEventValues(ev Event) Event {
	for _, field := range []*string{&ev.Method, &ev.Path, &ev.Query} {
		var cut bool
		*field, cut = eventcap.Truncate(*field, maxValueBytes)
		ev.Truncated = ev.Truncated || cut
	}
	for k, v := range ev.Headers {
		if cutValue, cut := eventcap.Truncate(v, maxValueBytes); cut {
			ev.Headers[k] = cutValue
			ev.Truncated = true
		}
	}
	return ev
}

type Server struct {
	cfg Config
}

func New(cfg Config) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8776"
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("invalid honeypot.listen: %w", err)
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, fmt.Errorf("honeypot.listen must bind localhost, got %q", cfg.Listen)
	}
	if cfg.JSONLPath == "" {
		return nil, fmt.Errorf("honeypot.jsonl_path is required")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 8192
	}
	if len(cfg.AllowedHeaders) == 0 {
		cfg.AllowedHeaders = []string{"user-agent", "referer"}
	}
	return &Server{cfg: cfg}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handle)
	return mux
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if shouldIgnorePath(r.URL.Path, s.cfg.IgnorePaths) {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	body := readLimitedBody(r.Body, s.cfg.MaxBodyBytes)
	ev := Event{
		Schema:        Schema,
		TS:            time.Now().In(collector.Location()).Format(time.RFC3339),
		IP:            clientIP(r, s.cfg.TrustForwardedFor),
		Method:        r.Method,
		Path:          r.URL.Path,
		Query:         r.URL.RawQuery,
		Trigger:       ClassifyTrigger(r.URL.Path, r.URL.RawQuery),
		Headers:       filteredHeaders(r.Header, s.cfg.AllowedHeaders),
		PostBody:      maskBody(body),
		IsWhitelisted: false,
	}
	// The dedupe key and trigger use the full values; only the stored copy is cut.
	ev.DedupeKey = buildDedupeKey(ev)
	ev = capEventValues(ev)
	_ = AppendEvent(s.cfg.JSONLPath, ev)

	w.WriteHeader(http.StatusForbidden)
}

// appendMu は AppendEvent の並行書き込みを直列化する。O_APPEND は PIPE_BUF(4KB) 超の
// 書き込みでアトミック性が保証されず、イベント JSON が 4KB を超えると並行 append で
// 行が混ざり JSON が破損しうるため Mutex でシリアライズする。
var appendMu sync.Mutex

func AppendEvent(path string, ev Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')

	appendMu.Lock()
	defer appendMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return err
	}
	return nil
}

// clientIP は記録する送信元 IP を返す。
//
// 既定では TCP の接続元しか見ない。X-Real-IP と X-Forwarded-For は要求を送る側が
// 自由に付けられるので、記録の IP を偽れてしまう。trustForwardedFor が明示され、
// かつ接続元がループバック（同じホストのリバースプロキシ）のときに限り、
// 最後の X-Forwarded-For 行の最後の値を読む（core/receiver と同じ決まり）。
func clientIP(r *http.Request, trustForwardedFor bool) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	peer := net.ParseIP(strings.TrimSpace(host))
	if peer == nil {
		return host
	}
	if trustForwardedFor && peer.IsLoopback() {
		if fwd := lastForwardedFor(r); fwd != nil {
			return fwd.String()
		}
	}
	return peer.String()
}

// lastForwardedFor は最後の X-Forwarded-For 行の最後の値を返す。プロキシによっては
// 受けた値に追記せず別の行として足すので、最初の行や前方の値は要求を送る側が
// 書いたものかもしれない。
func lastForwardedFor(r *http.Request) net.IP {
	vals := r.Header.Values("X-Forwarded-For")
	if len(vals) == 0 {
		return nil
	}
	parts := strings.Split(vals[len(vals)-1], ",")
	return net.ParseIP(strings.TrimSpace(parts[len(parts)-1]))
}

func readLimitedBody(body io.ReadCloser, limit int64) string {
	defer body.Close()
	if limit <= 0 {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(body, limit))
	return string(b)
}

func filteredHeaders(h http.Header, allowed []string) map[string]string {
	out := make(map[string]string)
	allow := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		allow[strings.ToLower(key)] = struct{}{}
	}
	for key, vals := range h {
		lower := strings.ToLower(key)
		if _, ok := allow[lower]; !ok {
			continue
		}
		out[lower] = strings.Join(vals, ", ")
	}
	return out
}

func shouldIgnorePath(path string, ignore []string) bool {
	for _, p := range ignore {
		if p != "" && path == p {
			return true
		}
	}
	return false
}

func buildDedupeKey(ev Event) string {
	ua := ev.Headers["user-agent"]
	sum := sha256.Sum256([]byte(strings.Join([]string{
		ev.TS, ev.IP, ev.Method, ev.Path, ev.Query, ev.Trigger, ua, ev.PostBody,
	}, "|")))
	return "honeypot|" + hex.EncodeToString(sum[:])
}

var maskBodyRe = regexp.MustCompile(`(?i)(password|passwd|token|secret|api[_-]?key)=([^&\s]+)`)

func maskBody(body string) string {
	if body == "" {
		return ""
	}
	return maskBodyRe.ReplaceAllString(body, `$1=***`)
}

func ClassifyTrigger(path, query string) string {
	s := strings.ToLower(path)
	q := strings.ToLower(query)
	switch {
	case containsAny(s, "webshell", "c99", "r57", "cmd.php", "shell.php", "wso.php"):
		return "backdoor"
	case q != "" && containsAny(q, "union+select", "union select", "select%20", "../", "%2e%2e", "etc/passwd", "<script", "%3cscript"):
		return "query_string"
	case strings.Contains(s, "wp-admin") || strings.Contains(s, "wp-login") || strings.Contains(s, "xmlrpc.php"):
		return "wordpress"
	case containsAny(s, "phpmyadmin", "phpma", "adminer", "mysqladmin"):
		return "db_tool"
	case containsAny(s, "vendor/phpunit", "phpunit", "/vendor/", "laravel", "thinkphp"):
		return "framework"
	case containsAny(s, "/.env", "/.git", "/.svn", "/.htaccess"):
		return "dotfile"
	case containsAny(s, "autodiscover", ".aspx", "owa/", "exchange"):
		return "microsoft"
	default:
		return "other"
	}
}

func containsAny(s string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}
