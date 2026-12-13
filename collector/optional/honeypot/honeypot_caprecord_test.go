package honeypot

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// capRecord keeps every record within its encoded size, whatever the content.
func TestCapRecordFitsEncodedLimit(t *testing.T) {
	headers := make(map[string]string, 40)
	for h := 0; h < 40; h++ {
		headers[strings.Repeat("<", 2000)+fmt.Sprint(h)] = strings.Repeat(" ", 1024)
	}
	r := hpRecord{
		Schema: strings.Repeat("&", 3000), TS: "2999-04-29T11:00:00+09:00",
		IP: strings.Repeat(">", 3000), Method: strings.Repeat("\x01", 3000),
		Path: strings.Repeat("\xff", 3000), Query: strings.Repeat("\"", 3000),
		Trigger: strings.Repeat("<", 3000), Headers: headers,
		PostBody: strings.Repeat("<", 9000), DedupeKey: strings.Repeat("<", 3000),
	}
	for _, limit := range []int{eventRecordBytes, recentRecordBytes} {
		got := capRecord(r, limit)
		b, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > limit {
			t.Fatalf("record is %d bytes, want <= %d", len(b), limit)
		}
		if !got.Truncated {
			t.Fatal("truncated flag not set")
		}
		if got.TS != r.TS {
			t.Fatalf("ts changed to %q", got.TS)
		}
		if len(got.Headers) > maxReportHeaders {
			t.Fatalf("headers = %d, want <= %d", len(got.Headers), maxReportHeaders)
		}
	}
	// A small record is left as it is.
	small := hpRecord{Schema: "honeypot.v1", TS: "2999-04-29T11:00:00+09:00", IP: "203.0.113.5", Method: "GET", Path: "/wp-login.php", Trigger: "wp", Headers: map[string]string{"user-agent": "ua"}}
	if got := capRecord(small, eventRecordBytes); got.Truncated || got.Path != small.Path || got.Headers["user-agent"] != "ua" {
		t.Fatalf("small record changed: %+v", got)
	}
}
