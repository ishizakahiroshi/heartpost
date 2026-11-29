package eventcap

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateKeepsUTF8Boundary(t *testing.T) {
	s := strings.Repeat("あ", 10) // 3 bytes each
	got, cut := Truncate(s, 8)
	if !cut || got != "ああ" || !utf8.ValidString(got) {
		t.Fatalf("Truncate = %q, %v", got, cut)
	}
	if got, cut := Truncate("short", 8); cut || got != "short" {
		t.Fatalf("short string changed: %q %v", got, cut)
	}
	if got, cut := Truncate(s, 0); cut || got != s {
		t.Fatal("max 0 must keep the value")
	}
}

func TestNewestKeepsTailWithinBudget(t *testing.T) {
	events := []string{"aaaa", "bbbb", "cccc", "dddd"} // each "xxxx" is 6 bytes as JSON
	kept, dropped := Newest(events, 2+6+1+6)
	if dropped != 2 || len(kept) != 2 || kept[0] != "cccc" || kept[1] != "dddd" {
		t.Fatalf("kept=%v dropped=%d", kept, dropped)
	}
	if kept, dropped := Newest(events, 0); dropped != 0 || len(kept) != 4 {
		t.Fatal("budget 0 must keep all")
	}
	if kept, dropped := Newest(events, 3); dropped != 4 || len(kept) != 0 {
		t.Fatalf("tiny budget: kept=%v dropped=%d", kept, dropped)
	}
}
