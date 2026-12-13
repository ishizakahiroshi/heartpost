package honeypot

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const bigSource = "198.51.100.7"

func bigRecord(t *testing.T, i int, headers map[string]string, body, path, query string) string {
	t.Helper()
	b, err := json.Marshal(hpRecord{
		Schema: "honeypot.v1", TS: fmt.Sprintf("2999-04-29T11:%02d:%02d+09:00", (i/60)%60, i%60),
		IP: bigSource, Method: "POST", Path: path, Query: query,
		Trigger: "other", Headers: headers, PostBody: body,
		DedupeKey: fmt.Sprintf("big%d", i),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

type budgetResult struct {
	EventsDropped int `json:"events_dropped"`
	Events        []struct {
		IP string `json:"ip"`
	} `json:"events"`
	RecentHits []json.RawMessage `json:"recent_hits"`
}

func collectDecoded(t *testing.T, lines []string) budgetResult {
	t.Helper()
	_, cfg := writeJSONL(t, lines)
	got, err := (&Collector{}).Collect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var decoded budgetResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func countOthers(r budgetResult) int {
	n := 0
	for _, ev := range r.Events {
		if ev.IP != bigSource {
			n++
		}
	}
	return n
}

// A few large records from one source, filled with characters that JSON
// escapes into six bytes, must not push the other sources' records out of
// events: the 200 newest records always fit in the budget.
func TestCollectEscapedRecordsDoNotEvictOthers(t *testing.T) {
	for _, fill := range []string{"<", "\x01", "a"} {
		t.Run(fmt.Sprintf("%q", fill), func(t *testing.T) {
			var lines []string
			for i := 0; i < 193; i++ {
				lines = append(lines, record(t, i, "a=1", "/wp-login.php", "", "ua"))
			}
			// The honeypot server stores up to 4096 bytes per value and 8192 for the body.
			long := strings.Repeat(fill, 4096)
			for i := 0; i < 7; i++ {
				lines = append(lines, bigRecord(t, i,
					map[string]string{"user-agent": long, "referer": long},
					strings.Repeat(fill, 8192), "/"+long, long))
			}
			got := collectDecoded(t, lines)
			if len(got.Events) != 200 || got.EventsDropped != 0 {
				t.Fatalf("events=%d dropped=%d, want 200 and 0", len(got.Events), got.EventsDropped)
			}
			if others := countOthers(got); others != 193 {
				t.Fatalf("other sources kept = %d, want 193", others)
			}
			if len(got.RecentHits) != 20 {
				t.Fatalf("recent_hits = %d, want 20", len(got.RecentHits))
			}
		})
	}
}

// One record with many large headers must not empty events.
func TestCollectRecordWithManyHeadersKeepsOthers(t *testing.T) {
	var lines []string
	for i := 0; i < 193; i++ {
		lines = append(lines, record(t, i, "a=1", "/wp-login.php", "", "ua"))
	}
	headers := make(map[string]string, 40)
	for h := 0; h < 40; h++ {
		headers[fmt.Sprintf("x-h%02d", h)] = strings.Repeat("<", 1024)
	}
	lines = append(lines, bigRecord(t, 0, headers, "", "/x", ""))
	got := collectDecoded(t, lines)
	if len(got.Events) != 194 || got.EventsDropped != 0 {
		t.Fatalf("events=%d dropped=%d, want 194 and 0", len(got.Events), got.EventsDropped)
	}
	if others := countOthers(got); others != 193 {
		t.Fatalf("other sources kept = %d, want 193", others)
	}
	if len(got.RecentHits) != 20 {
		t.Fatalf("recent_hits = %d, want 20", len(got.RecentHits))
	}
}
