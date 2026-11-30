// Package eventcap bounds the size of log-derived values that collectors put
// into a report.
//
// Log lines and honeypot requests carry strings chosen by outside visitors
// (User-Agent, path, referer, request body). Without a bound, a handful of
// long requests can push one report past the monitor's body limit, and the
// monitor then rejects the whole report, so the host looks silent. Collectors
// cut each string with Truncate and keep the newest events within a JSON byte
// budget with Newest. The original log or JSONL on the server is left as is.
package eventcap

import (
	"encoding/json"
	"unicode/utf8"
)

const (
	// FieldBytes is the default upper bound for one string taken from a log line.
	FieldBytes = 1024
	// EventsJSONBytes is the default budget for one collector's events, measured
	// as compact JSON. It leaves room for the other collectors under the
	// monitor's default 1 MiB body limit.
	EventsJSONBytes = 256 * 1024
)

// Truncate returns s cut to at most max bytes without splitting a UTF-8
// sequence, and whether anything was cut. max <= 0 returns s unchanged.
func Truncate(s string, max int) (string, bool) {
	if max <= 0 || len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// JSONStringLen returns the number of bytes s takes inside a JSON string as
// written by encoding/json (json.Marshal, which escapes <, > and &), without
// the surrounding quotes. Characters that the encoder may write in either a
// short or a \u form are counted as the longer form, so the result never
// underestimates.
func JSONStringLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		w, size := jsonRuneLen(s, i)
		n += w
		i += size
	}
	return n
}

// TruncateJSON returns s cut so that its JSON-encoded form (see JSONStringLen)
// is at most max bytes, without splitting a UTF-8 sequence, and whether
// anything was cut. max < 0 returns s unchanged.
func TruncateJSON(s string, max int) (string, bool) {
	if max < 0 {
		return s, false
	}
	n := 0
	for i := 0; i < len(s); {
		w, size := jsonRuneLen(s, i)
		if n+w > max {
			return s[:i], true
		}
		n += w
		i += size
	}
	return s, false
}

// jsonRuneLen returns the encoded width of the character starting at s[i] and
// the number of input bytes it occupies.
func jsonRuneLen(s string, i int) (width, size int) {
	b := s[i]
	if b < utf8.RuneSelf {
		switch {
		case b == '"' || b == '\\' || b == '\n' || b == '\r' || b == '\t':
			return 2, 1
		case b < 0x20 || b == '<' || b == '>' || b == '&':
			return 6, 1 // \u00XX
		default:
			return 1, 1
		}
	}
	r, size := utf8.DecodeRuneInString(s[i:])
	if r == utf8.RuneError && size == 1 {
		return 6, 1 // invalid byte becomes �
	}
	if r == ' ' || r == ' ' {
		return 6, size
	}
	return size, size
}

// Newest keeps the newest events (the tail of the slice) whose compact JSON
// fits in maxBytes in total, and returns them in their original order together
// with the number of events that were left out. An event that cannot fit even
// on its own is skipped instead of ending the walk, so one oversized event does
// not drop every event older than it. maxBytes <= 0 keeps all.
func Newest[T any](events []T, maxBytes int) ([]T, int) {
	if maxBytes <= 0 || len(events) == 0 {
		return events, 0
	}
	used := 2 // the surrounding brackets
	keep := make([]bool, len(events))
	kept := 0
	for i := len(events) - 1; i >= 0; i-- {
		b, err := json.Marshal(events[i])
		if err != nil || 2+len(b) > maxBytes {
			continue // can never fit; look at the older events
		}
		size := len(b)
		if kept > 0 {
			size++ // separating comma
		}
		if used+size > maxBytes {
			break
		}
		used += size
		keep[i] = true
		kept++
	}
	if kept == len(events) {
		return events, 0
	}
	out := make([]T, 0, kept)
	for i, ok := range keep {
		if ok {
			out = append(out, events[i])
		}
	}
	return out, len(events) - kept
}
