package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/ishizakahiroshi/heartpost/collector"
	"github.com/ishizakahiroshi/heartpost/report"
	"time"
)

// pendingCommit は、送信に成功してから確定する collector の手元の記録（collector.Committer）。
type pendingCommit struct {
	name      string
	committer collector.Committer
}

// commitAll は延ばしていた手元の記録を確定する。失敗は WARN に残し、残りは続ける。
func (r *Runner) commitAll(commits []pendingCommit) {
	for _, p := range commits {
		if err := p.committer.Commit(); err != nil {
			r.opts.Logger.Printf("WARN: collector=%s record sent events: %v", p.name, err)
		}
	}
}

func (r *Runner) collect(ctx context.Context, tasks []Task) (map[string]any, error) {
	values, commits, err := r.collectPending(ctx, tasks)
	// この経路は送信を伴わないので、延ばされていた記録はその場で確定する（これまでと同じ）。
	r.commitAll(commits)
	return values, err
}

// collectPending は collect と同じく値を集め、送信の後に確定する記録を別に返す。
func (r *Runner) collectPending(ctx context.Context, tasks []Task) (map[string]any, []pendingCommit, error) {
	var commits []pendingCommit
	results := make(map[string]any, len(tasks))
	for _, task := range tasks {
		if !task.Always && !JobEnabled(r.opts.Jobs, task.Name) {
			continue
		}
		if err := ctx.Err(); err != nil {
			if r.opts.CancelPolicy != ReportCanceled {
				return results, commits, err
			}
			results[task.Name] = report.CollectorError(err)
			continue
		}
		value, err := task.Collect(ctx)
		if err != nil {
			r.opts.Logger.Printf("WARN: collector=%s error: %v", task.Name, err)
			results[task.Name] = report.CollectorError(err)
			continue
		}
		notes, _ := value.(interface{ CollectNotes() []string })
		if committer, ok := value.(collector.Committer); ok && committer != nil {
			commits = append(commits, pendingCommit{name: task.Name, committer: committer})
		}
		if r.opts.Encoding == TypedIndented {
			raw, err := json.Marshal(value)
			if err != nil {
				results[task.Name] = report.CollectorError(err)
				continue
			}
			value = json.RawMessage(raw)
		}
		results[task.Name] = value
		r.opts.Logger.Printf("INFO: collector=%s ok", task.Name)
		if notes != nil {
			for _, note := range notes.CollectNotes() {
				r.opts.Logger.Printf("INFO: collector=%s %s", task.Name, note)
			}
		}
	}
	return results, commits, nil
}

func (r *Runner) encode(values map[string]any) ([]byte, error) {
	return EncodePayload(r.opts.Identity, time.Now(), r.opts.Location, values, r.opts.Encoding, r.opts.MarshalFailureEmptyObject)
}

// EncodePayload preserves both the typed public encoding and sorted-key legacy
// encodings while keeping report field names and time formatting in one place.
func EncodePayload(id Identity, at time.Time, location *time.Location, values map[string]any, encoding Encoding, emptyOnFailure bool) ([]byte, error) {
	var payload any
	if encoding == TypedIndented {
		raw := make(map[string]json.RawMessage, len(values))
		for name, value := range values {
			data, err := json.Marshal(value)
			if err != nil {
				return nil, err
			}
			raw[name] = data
		}
		payload = report.Build(id.ID, id.Label, id.Type, at, location, raw)
	} else {
		payload = map[string]any{"agent_id": id.ID, "agent_label": id.Label, "agent_type": id.Type, "reported_at": report.FormatTime(at, location), "collectors": values}
	}
	var body []byte
	var err error
	if encoding == SortedCompact {
		body, err = json.Marshal(payload)
	} else {
		body, err = json.MarshalIndent(payload, "", "  ")
	}
	if err != nil && emptyOnFailure {
		return []byte("{}"), nil
	}
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}
	return body, nil
}
