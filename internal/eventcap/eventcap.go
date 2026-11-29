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

// Newest keeps the newest events (the tail of the slice) whose compact JSON
// fits in maxBytes in total, and returns them in their original order together
// with the number of older events that were left out. maxBytes <= 0 keeps all.
func Newest[T any](events []T, maxBytes int) ([]T, int) {
	if maxBytes <= 0 || len(events) == 0 {
		return events, 0
	}
	used := 2 // the surrounding brackets
	start := len(events)
	for i := len(events) - 1; i >= 0; i-- {
		b, err := json.Marshal(events[i])
		if err != nil {
			break
		}
		size := len(b)
		if i != len(events)-1 {
			size++ // separating comma
		}
		if used+size > maxBytes {
			break
		}
		used += size
		start = i
	}
	return events[start:], start
}
