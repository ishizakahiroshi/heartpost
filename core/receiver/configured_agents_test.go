package receiver

import (
	"context"
	"testing"
	"time"
)

// An agent removed from agent_keys keeps its saved state but is no longer
// checked, notified or listed. Putting its key back brings it back.
func TestRemovedAgentIsNotCheckedOrListed(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	report1(t, store, "web-01", base)
	report1(t, store, "web-02", base)

	// Restart with web-02 removed from the configuration.
	restarted, err := NewStore(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	restarted.SetConfiguredAgents(map[string]string{"web-01": ""})

	fake := &fakeNotifier{}
	checker := NewChecker(restarted, Thresholds{Default: 15 * time.Minute}, fake)
	checker.SetLogf(func(string, ...any) {})
	sent := checker.Check(context.Background(), base.Add(time.Hour))
	if len(sent) != 1 || sent[0].AgentID != "web-01" {
		t.Fatalf("notifications = %+v, want only web-01", sent)
	}

	d, err := NewDashboard(restarted, Thresholds{Default: 15 * time.Minute}, BasicAuth{}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	page := d.buildPage(base.Add(time.Hour))
	if page.TotalCount != 1 || page.DownCount != 1 || page.Rows[0].AgentID != "web-01" {
		t.Fatalf("page = %+v, want only web-01", page)
	}

	// The saved state is kept: with the key back, web-02 returns with its last_seen.
	again, err := NewStore(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	again.SetConfiguredAgents(map[string]string{"web-01": "", "web-02": ""})
	found := false
	for _, st := range again.States() {
		if st.AgentID == "web-02" {
			found = true
			if !st.LastSeen.Equal(base) {
				t.Errorf("web-02 last_seen = %v, want %v", st.LastSeen, base)
			}
		}
	}
	if !found {
		t.Fatal("web-02 state was lost")
	}
}

// The label in the monitor's configuration wins over the label the agent reports.
func TestConfiguredLabelWinsOverReportedLabel(t *testing.T) {
	store, err := NewStore(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureAgent("db-01", "db-01 (nightly cron)"); err != nil {
		t.Fatal(err)
	}
	store.SetConfiguredAgents(map[string]string{"db-01": "db-01 (nightly cron)", "web-01": ""})
	base := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	if err := store.Append(Record{AgentID: "db-01", AgentLabel: ""}, base); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(Record{AgentID: "web-01", AgentLabel: "web-01 (front)"}, base); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{}
	for _, st := range store.States() {
		labels[st.AgentID] = st.Label()
	}
	if labels["db-01"] != "db-01 (nightly cron)" {
		t.Errorf("db-01 label = %q, want the configured label", labels["db-01"])
	}
	if labels["web-01"] != "web-01 (front)" {
		t.Errorf("web-01 label = %q, want the reported label", labels["web-01"])
	}

	fake := &fakeNotifier{}
	checker := NewChecker(store, Thresholds{Default: 15 * time.Minute}, fake)
	checker.SetLogf(func(string, ...any) {})
	for _, ev := range checker.Check(context.Background(), base.Add(time.Hour)) {
		if ev.AgentID == "db-01" && ev.AgentLabel != "db-01 (nightly cron)" {
			t.Errorf("notification label = %q, want the configured label", ev.AgentLabel)
		}
	}
}

// Without SetConfiguredAgents every saved agent is handled, as before.
func TestStoreWithoutConfigurationListsAllAgents(t *testing.T) {
	store, err := NewStore(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	report1(t, store, "web-01", base)
	report1(t, store, "web-02", base)
	if n := len(store.States()); n != 2 {
		t.Fatalf("States() = %d agents, want 2", n)
	}
}
