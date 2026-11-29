// honeypot パッケージは Agent honeypot JSONL を集計し、詳細 events を Monitor に送る。
// 1レコードのフォーマット:
//
//	{"ts":"...","ip":"...","method":"GET","path":"...","query":"...","trigger":"...","is_whitelisted":false,"headers":{...}}
package honeypot

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	collector "github.com/ishizakahiroshi/heartpost/collector/optional"
	"github.com/ishizakahiroshi/heartpost/internal/eventcap"
)

type Collector struct{}

func (c *Collector) Name() string     { return "honeypot" }
func (c *Collector) Interval() string { return "security" }

type hpRecord struct {
	Schema        string            `json:"schema"`
	TS            string            `json:"ts"`
	IP            string            `json:"ip"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Query         string            `json:"query"`
	Trigger       string            `json:"trigger"`
	IsWhitelisted bool              `json:"is_whitelisted"`
	Headers       map[string]string `json:"headers"`
	PostBody      string            `json:"post_body,omitempty"`
	DedupeKey     string            `json:"dedupe_key,omitempty"`
	// Truncated は報告に載せるときに値を切ったとき true。JSONL の原本は切らない。
	Truncated bool `json:"truncated,omitempty"`
}

// CollectResult は Monitor へ送るサマリー
type CollectResult struct {
	TotalHits     int            `json:"total_hits"`
	UniqueIPs     int            `json:"unique_ips"`
	TriggerCounts map[string]int `json:"trigger_counts"`
	TopIPs        []IPCount      `json:"top_ips"`
	RecentHits    []hpRecord     `json:"recent_hits"`
	NewEvents     int            `json:"new_events"`
	Events        []hpRecord     `json:"events"`
	JSONLPath     string         `json:"jsonl_path"`
	PeriodDays    int            `json:"period_days"`
	// EventsDropped は大きさの予算を超えたため events に載せなかった古い記録の件数。
	EventsDropped int `json:"events_dropped,omitempty"`
	// SkippedOversize は JSONL の 1 行が maxLineBytes を超えたため読み飛ばした行数。
	SkippedOversize int `json:"skipped_oversize,omitempty"`
}

const (
	// maxLineBytes は JSONL の 1 行として読む上限。超えた行は読み飛ばして数える。
	maxLineBytes = 512 * 1024
	// maxPostBodyBytes は報告に載せる post_body の上限。
	maxPostBodyBytes = 512
	// recentHitsJSONBytes と eventsJSONBytes は recent_hits と events の JSON の予算。
	// 合わせて eventcap.EventsJSONBytes に収める。
	recentHitsJSONBytes = 64 * 1024
	eventsJSONBytes     = eventcap.EventsJSONBytes - recentHitsJSONBytes
)

type IPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

func (c *Collector) Collect(cfg collector.Config) (interface{}, error) {
	jsonlPath := cfg.Honeypot.JSONLPath
	if jsonlPath == "" {
		if cfg.Paths.DataDir == "" {
			return nil, nil
		}
		jsonlPath = filepath.Join(cfg.Paths.DataDir, "logs", "honeypot.jsonl")
	}
	if _, err := os.Stat(jsonlPath); os.IsNotExist(err) {
		if cfg.Paths.DataDir == "" {
			return nil, nil
		}
		legacyDir := filepath.Join(cfg.Paths.DataDir, "json", "honeypot")
		if _, err := os.Stat(legacyDir); os.IsNotExist(err) {
			return nil, nil
		}
		cutoff := time.Now().AddDate(0, 0, -cfg.Rules.HoneypotDays)
		records, skipped, err := loadRecords(legacyDir, cutoff)
		if err != nil {
			return nil, fmt.Errorf("load legacy honeypot records: %w", err)
		}
		res := buildResult(records, cfg.Rules.HoneypotDays, legacyDir)
		res.SkippedOversize = skipped
		return res, nil
	} else if err != nil {
		// ハニーポット未導入環境では (nil, nil) を返す
		return nil, nil
	}

	cutoff := time.Now().AddDate(0, 0, -cfg.Rules.HoneypotDays)
	records, skipped, err := readJSONL(jsonlPath, cutoff)
	if err != nil {
		return nil, fmt.Errorf("load honeypot records: %w", err)
	}

	res := buildResult(records, cfg.Rules.HoneypotDays, jsonlPath)
	res.SkippedOversize = skipped
	return res, nil
}

func loadRecords(dir string, cutoff time.Time) ([]hpRecord, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, err
	}

	var records []hpRecord
	skipped := 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".jsonl" {
			continue
		}
		recs, n, err := readJSONL(filepath.Join(dir, e.Name()), cutoff)
		if err != nil {
			continue
		}
		records = append(records, recs...)
		skipped += n
	}
	return records, skipped, nil
}

// readJSONL は path を 1 行ずつ読む。maxLineBytes を超える行はエラーにせず読み飛ばし、
// その行数を返す（1 行のために collector が毎回止まらないようにする）。
// 末尾の改行の無い行（書き込みの途中）も読む。
func readJSONL(path string, cutoff time.Time) ([]hpRecord, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	var records []hpRecord
	skipped := 0
	rd := bufio.NewReaderSize(f, 64*1024)
	var line []byte
	tooLong := false
	for {
		chunk, err := rd.ReadSlice('\n')
		if len(chunk) > 0 && !tooLong {
			if len(line)+len(chunk) > maxLineBytes+1 { // +1 for the newline
				tooLong = true
				line = line[:0]
			} else {
				line = append(line, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && err != io.EOF {
			return nil, 0, err
		}
		if tooLong {
			skipped++
		} else if len(line) > 0 {
			if r, ok := parseRecord(line, cutoff); ok {
				records = append(records, r)
			}
		}
		line = line[:0]
		tooLong = false
		if err == io.EOF {
			break
		}
	}
	return records, skipped, nil
}

func parseRecord(line []byte, cutoff time.Time) (hpRecord, bool) {
	var r hpRecord
	if err := json.Unmarshal(line, &r); err != nil {
		return hpRecord{}, false
	}
	t, err := time.Parse(time.RFC3339, r.TS)
	if err != nil || t.Before(cutoff) {
		return hpRecord{}, false
	}
	return r, true
}

// capRecord は報告に載せる 1 件の値を切る。post_body は maxPostBodyBytes、
// path・query・ヘッダの値は eventcap.FieldBytes まで。
func capRecord(r hpRecord) hpRecord {
	var cut bool
	r.PostBody, cut = eventcap.Truncate(r.PostBody, maxPostBodyBytes)
	r.Truncated = r.Truncated || cut
	for _, field := range []*string{&r.IP, &r.Method, &r.Path, &r.Query, &r.Trigger} {
		*field, cut = eventcap.Truncate(*field, eventcap.FieldBytes)
		r.Truncated = r.Truncated || cut
	}
	if len(r.Headers) > 0 {
		headers := make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			k, cutKey := eventcap.Truncate(k, eventcap.FieldBytes)
			v, cutValue := eventcap.Truncate(v, eventcap.FieldBytes)
			headers[k] = v
			r.Truncated = r.Truncated || cutKey || cutValue
		}
		r.Headers = headers
	}
	return r
}

func capRecords(records []hpRecord, budget int) ([]hpRecord, int) {
	if len(records) == 0 {
		return records, 0
	}
	capped := make([]hpRecord, len(records))
	for i, r := range records {
		capped[i] = capRecord(r)
	}
	return eventcap.Newest(capped, budget)
}

func buildResult(records []hpRecord, periodDays int, jsonlPath string) *CollectResult {
	triggerCounts := make(map[string]int)
	ipCounts := make(map[string]int)

	for _, r := range records {
		if r.Trigger != "" {
			triggerCounts[r.Trigger]++
		}
		if r.IP != "" {
			ipCounts[r.IP]++
		}
	}

	// Top10 IP
	type kv struct {
		k string
		v int
	}
	var sorted []kv
	for k, v := range ipCounts {
		sorted = append(sorted, kv{k, v})
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].v > sorted[j].v })
	top := 10
	if len(sorted) < top {
		top = len(sorted)
	}
	topIPs := make([]IPCount, top)
	for i := 0; i < top; i++ {
		topIPs[i] = IPCount{IP: sorted[i].k, Count: sorted[i].v}
	}

	// 直近20件（末尾）
	recent := records
	if len(recent) > 20 {
		recent = recent[len(recent)-20:]
	}
	events := records
	if len(events) > 200 {
		events = events[len(events)-200:]
	}
	// 外から届いた値（本文・パス・ヘッダ）で報告が monitor の上限を超えないよう、
	// 1 件ずつ切ったうえで JSON の大きさの予算に収める。JSONL の原本は切らない。
	newEvents := len(events)
	recent, _ = capRecords(recent, recentHitsJSONBytes)
	events, dropped := capRecords(events, eventsJSONBytes)

	return &CollectResult{
		TotalHits:     len(records),
		UniqueIPs:     len(ipCounts),
		TriggerCounts: triggerCounts,
		TopIPs:        topIPs,
		RecentHits:    recent,
		NewEvents:     newEvents,
		Events:        events,
		JSONLPath:     jsonlPath,
		PeriodDays:    periodDays,
		EventsDropped: dropped,
	}
}
