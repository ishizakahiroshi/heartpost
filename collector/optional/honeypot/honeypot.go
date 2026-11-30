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
	// maxRecentHits と maxReportEvents は recent_hits と events に載せる件数の上限。
	maxRecentHits   = 20
	maxReportEvents = 200
	// recentRecordBytes と eventRecordBytes は 1 件の JSON（エスケープ後）の上限。
	// 上限の件数がちょうど予算に収まる大きさにして、大きな記録を送り込まれても
	// ほかの記録が予算から追い出されないようにする。
	recentRecordBytes = (recentHitsJSONBytes-2)/maxRecentHits - 1
	eventRecordBytes  = (eventsJSONBytes-2)/maxReportEvents - 1
	// maxReportHeaders と headerKeyBytes はヘッダの個数と名前の長さの上限。
	maxReportHeaders = 8
	headerKeyBytes   = 64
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

// capRecord は報告に載せる 1 件の値を切る。大きさはすべて JSON にしたあと
// （<>& や制御文字のエスケープの後）で測る。post_body は maxPostBodyBytes、
// そのほかの文字列とヘッダの値は eventcap.FieldBytes、ヘッダは名前順に
// maxReportHeaders 個・名前は headerKeyBytes まで。そのうえで 1 件の JSON が
// limit を超えるあいだ、いちばん長い値から順に縮める（ts は縮めない）。
func capRecord(r hpRecord, limit int) hpRecord {
	cut := false
	trunc := func(s *string, max int) {
		var c bool
		*s, c = eventcap.TruncateJSON(*s, max)
		cut = cut || c
	}
	trunc(&r.PostBody, maxPostBodyBytes)
	for _, field := range []*string{&r.Schema, &r.TS, &r.IP, &r.Method, &r.Path, &r.Query, &r.Trigger, &r.DedupeKey} {
		trunc(field, eventcap.FieldBytes)
	}

	type header struct{ k, v string }
	var headers []header
	hadHeaders := r.Headers != nil
	if len(r.Headers) > 0 {
		keys := make([]string, 0, len(r.Headers))
		for k := range r.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > maxReportHeaders {
			keys = keys[:maxReportHeaders]
			cut = true
		}
		for _, k := range keys {
			h := header{k, r.Headers[k]}
			trunc(&h.k, headerKeyBytes)
			trunc(&h.v, eventcap.FieldBytes)
			headers = append(headers, h)
		}
	}

	for {
		r.Truncated = r.Truncated || cut
		if hadHeaders {
			r.Headers = make(map[string]string, len(headers))
			for _, h := range headers {
				r.Headers[h.k] = h.v
			}
		}
		if limit <= 0 {
			return r
		}
		b, err := json.Marshal(r)
		if err != nil || len(b) <= limit {
			return r
		}
		excess := len(b) - limit

		var target *string
		longest := 0
		candidates := []*string{&r.PostBody, &r.Path, &r.Query, &r.IP, &r.Method, &r.Trigger, &r.DedupeKey, &r.Schema}
		for i := range headers {
			candidates = append(candidates, &headers[i].v)
		}
		for _, f := range candidates {
			if n := eventcap.JSONStringLen(*f); n > longest {
				longest, target = n, f
			}
		}
		if target == nil {
			if len(headers) == 0 {
				return r // nothing left to shrink
			}
			headers = headers[:len(headers)-1]
			cut = true
			continue
		}
		next := longest - excess
		if next < 0 {
			next = 0
		}
		trunc(target, next)
	}
}

// capRecords は 1 件ずつ perRecord に収めてから、新しいものから budget に収める。
func capRecords(records []hpRecord, budget, perRecord int) ([]hpRecord, int) {
	if len(records) == 0 {
		return records, 0
	}
	capped := make([]hpRecord, len(records))
	for i, r := range records {
		capped[i] = capRecord(r, perRecord)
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

	// 直近 maxRecentHits 件（末尾）
	recent := records
	if len(recent) > maxRecentHits {
		recent = recent[len(recent)-maxRecentHits:]
	}
	events := records
	if len(events) > maxReportEvents {
		events = events[len(events)-maxReportEvents:]
	}
	// 外から届いた値（本文・パス・ヘッダ）で報告が monitor の上限を超えないよう、
	// 1 件ずつ切ったうえで JSON の大きさの予算に収める。1 件の上限は、上限の件数が
	// 予算にちょうど収まる大きさなので、大きな記録がほかの記録を追い出さない。
	// JSONL の原本は切らない。
	newEvents := len(events)
	recent, _ = capRecords(recent, recentHitsJSONBytes, recentRecordBytes)
	events, dropped := capRecords(events, eventsJSONBytes, eventRecordBytes)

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
