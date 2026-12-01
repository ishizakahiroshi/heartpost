package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/ishizakahiroshi/heartpost/report"
)

// maxReportBodyBytes is the monitor's default receive limit (core/receiver
// DefaultMaxBodyBytes). A larger body is rejected as a whole, so the host would
// look silent; the cycle shrinks the report below this size before sending.
var maxReportBodyBytes = 1 << 20

// eventKeys are the top-level keys that carry log-derived records in collector
// results. They are the first thing left out when a report is too large.
var eventKeys = []string{"events", "recent_hits"}

// encodeWithinLimit encodes values and, when the body exceeds the monitor's
// default limit, re-encodes it first without log events and then, if needed,
// with the largest collectors replaced by an error object. The liveness report
// and the small collectors are always delivered.
func (r *Runner) encodeWithinLimit(values map[string]any) ([]byte, error) {
	body, err := r.encode(values)
	if err != nil || len(body) <= maxReportBodyBytes {
		return body, err
	}
	r.opts.Logger.Printf("WARN: report is %d bytes, over the %d byte limit; sending it without log events", len(body), maxReportBodyBytes)
	shrunk := make(map[string]any, len(values))
	for name, value := range values {
		shrunk[name] = withoutEvents(value)
	}
	body, err = r.encode(shrunk)
	if err != nil || len(body) <= maxReportBodyBytes {
		return body, err
	}
	type sized struct {
		name string
		size int
	}
	var order []sized
	for name, value := range shrunk {
		raw, err := json.Marshal(value)
		if err != nil {
			continue
		}
		order = append(order, sized{name, len(raw)})
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].size != order[j].size {
			return order[i].size > order[j].size
		}
		return order[i].name < order[j].name
	})
	for _, item := range order {
		r.opts.Logger.Printf("WARN: collector=%s result omitted: report still over %d bytes", item.name, maxReportBodyBytes)
		shrunk[item.name] = report.CollectorError(fmt.Errorf("result omitted: report exceeded %d bytes", maxReportBodyBytes))
		body, err = r.encode(shrunk)
		if err != nil || len(body) <= maxReportBodyBytes {
			return body, err
		}
	}
	return body, err
}

// withoutEvents returns value without its top-level event lists, recording how
// many events were left out in events_dropped. Values that are not JSON objects
// or carry no event lists are returned unchanged.
func withoutEvents(value any) any {
	raw, ok := value.(json.RawMessage)
	if !ok {
		var err error
		if raw, err = json.Marshal(value); err != nil {
			return value
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return value
	}
	dropped := int64(0)
	found := false
	for _, key := range eventKeys {
		list, present := obj[key]
		if !present {
			continue
		}
		found = true
		if key == "events" {
			if items, ok := list.([]any); ok {
				dropped += int64(len(items))
			}
		}
		delete(obj, key)
	}
	if !found {
		return value
	}
	if prev, ok := obj["events_dropped"].(json.Number); ok {
		if n, err := prev.Int64(); err == nil {
			dropped += n
		}
	}
	obj["events_dropped"] = dropped
	out, err := json.Marshal(obj)
	if err != nil {
		return value
	}
	return json.RawMessage(out)
}
