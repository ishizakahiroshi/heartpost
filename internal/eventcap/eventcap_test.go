package eventcap

import (
	"encoding/json"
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

// One event larger than the whole budget must not drop the older events.
func TestNewestSkipsEventLargerThanBudget(t *testing.T) {
	events := []string{"aaaa", "bbbb", strings.Repeat("z", 100)}
	kept, dropped := Newest(events, 2+6+1+6)
	if dropped != 1 || len(kept) != 2 || kept[0] != "aaaa" || kept[1] != "bbbb" {
		t.Fatalf("kept=%v dropped=%d", kept, dropped)
	}
}

func TestJSONStringLenMatchesMarshal(t *testing.T) {
	for _, s := range []string{
		"plain", "<>&", "\x01\x1f", "\"\\\n\r\t", "\b\f", "あ", "  ", "\xff\xfe", "\x7f", "",
	} {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		got, want := JSONStringLen(s), len(b)-2
		if got < want {
			t.Fatalf("JSONStringLen(%q) = %d, below the encoded %d", s, got, want)
		}
		if s != "\b\f" && got != want {
			t.Fatalf("JSONStringLen(%q) = %d, want %d", s, got, want)
		}
	}
}

func TestTruncateJSONBoundsEncodedSize(t *testing.T) {
	for _, s := range []string{strings.Repeat("<", 100), strings.Repeat("あ", 50), strings.Repeat("\xff", 40), strings.Repeat("a", 10)} {
		got, cut := TruncateJSON(s, 20)
		b, _ := json.Marshal(got)
		if len(b)-2 > 20 || !utf8.ValidString(got) && utf8.ValidString(s) {
			t.Fatalf("TruncateJSON(%q) = %q (%d encoded bytes)", s, got, len(b)-2)
		}
		if cut != (got != s) {
			t.Fatalf("cut flag %v for %q -> %q", cut, s, got)
		}
	}
	if got, cut := TruncateJSON("<", 0); cut != true || got != "" {
		t.Fatalf("max 0: %q %v", got, cut)
	}
}
