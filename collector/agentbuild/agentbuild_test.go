package agentbuild

import (
	"encoding/json"
	"runtime/debug"
	"testing"

	"github.com/ishizakahiroshi/heartpost/collector"
)

func withBuildInfo(t *testing.T, info *debug.BuildInfo, ok bool) {
	t.Helper()
	old := readBuildInfo
	readBuildInfo = func() (*debug.BuildInfo, bool) { return info, ok }
	t.Cleanup(func() { readBuildInfo = old })
}

func TestReadFromDependentBinary(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{
		GoVersion: "go1.26.11",
		Main:      debug.Module{Path: "example.com/agent", Version: "(devel)"},
		Deps:      []*debug.Module{{Path: "example.com/other", Version: "v1.0.0"}, {Path: heartpostModule, Version: "v0.3.6"}},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
			{Key: "vcs.modified", Value: "false"},
			{Key: "vcs.time", Value: "2026-12-02T00:00:00Z"},
		},
	}, true)
	got := Read()
	want := Result{Revision: "0123456789abcdef0123456789abcdef01234567", VCSTime: "2026-12-02T00:00:00Z", GoVersion: "go1.26.11", Module: "example.com/agent", Heartpost: "v0.3.6"}
	if got != want {
		t.Fatalf("Read() = %+v, want %+v", got, want)
	}
}

func TestReadModifiedAndReplacedHeartpost(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{
		Main:     debug.Module{Path: "example.com/agent"},
		Deps:     []*debug.Module{{Path: heartpostModule, Version: "v0.3.5", Replace: &debug.Module{Path: "../heartpost", Version: "v0.3.6-local"}}},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.modified", Value: "true"}},
	}, true)
	got := Read()
	if !got.Modified || got.Heartpost != "v0.3.6-local" {
		t.Fatalf("Read() = %+v, want modified with the replacement version", got)
	}
}

func TestReadHeartpostItself(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{Main: debug.Module{Path: heartpostModule, Version: "v0.3.6"}}, true)
	if got := Read(); got.Heartpost != "v0.3.6" || got.Module != heartpostModule {
		t.Fatalf("Read() = %+v, want the main module version", got)
	}
}

// A binary without VCS stamping reports an empty revision; the Monitor treats it as unknown.
func TestReadWithoutVCSOrBuildInfo(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{GoVersion: "go1.26.11", Main: debug.Module{Path: "example.com/agent"}}, true)
	if got := Read(); got.Revision != "" || got.Modified || got.GoVersion != "go1.26.11" {
		t.Fatalf("Read() = %+v, want an empty revision", got)
	}
	withBuildInfo(t, nil, false)
	if got := Read(); got != (Result{}) {
		t.Fatalf("Read() = %+v, want the zero value", got)
	}
}

func TestCollectorReportsUnderStableNames(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{Main: debug.Module{Path: "example.com/agent"}, Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}}, true)
	var c collector.Collector = &Collector{}
	if c.Name() != "agent_build" {
		t.Fatalf("Name() = %q", c.Name())
	}
	v, err := c.Collect(collector.Config{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"revision", "modified", "go_version", "module", "heartpost_version"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("missing field %q in %s", key, raw)
		}
	}
	if _, ok := fields["vcs_time"]; ok {
		t.Fatalf("vcs_time must be omitted when absent: %s", raw)
	}
}
