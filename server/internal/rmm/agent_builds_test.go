package rmm

import (
	"slices"
	"testing"
)

func TestSupersededBy(t *testing.T) {
	builds := []agentBuild{
		{ID: 1, Version: "0.1.30", OS: "windows", Arch: "x86_64", Active: true, Stage: "all", State: "active"},
		{ID: 2, Version: "0.1.31", OS: "windows", Arch: "x86_64", Active: true},
		{ID: 3, Version: "0.1.32", OS: "windows", Arch: "x86_64", Active: true, Stage: "all", State: "active"},
		{ID: 4, Version: "0.1.33", OS: "windows", Arch: "x86_64", Active: true, Stage: "pilot", State: "active"},
		{ID: 5, Version: "0.1.34", OS: "windows", Arch: "x86_64", Active: true, Stage: "all", State: "halted"},
		// Another platform: nothing there reaches everyone.
		{ID: 6, Version: "0.1.20", OS: "windows", Arch: "aarch64", Active: true, Stage: "pilot", State: "active"},
		// An inactive build's rollout offers nothing, so it supersedes nothing.
		{ID: 7, Version: "0.2.0", OS: "linux", Arch: "x86_64", Stage: "all", State: "active"},
		{ID: 8, Version: "0.1.0", OS: "linux", Arch: "x86_64", Active: true, Stage: "all", State: "active"},
	}
	got := supersededBy(builds)
	want := map[int64]string{1: "0.1.32", 2: "0.1.32"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for id, v := range want {
		if got[id] != v {
			t.Errorf("build %d: got %q, want %q", id, got[id], v)
		}
	}
}

func TestOldBuilds(t *testing.T) {
	b := func(id int64, version, stage, state string) agentBuild {
		return agentBuild{ID: id, Version: version, OS: "windows", Arch: "x86_64", Active: true, Stage: stage, State: state}
	}
	builds := []agentBuild{
		b(1, "0.1.28", "", ""),            // old: deleted
		b(2, "0.1.29", "", ""),            // pinned: kept
		b(3, "0.1.30", "all", "active"),   // superseded by 0.1.33: deleted
		b(4, "0.1.31", "all", "paused"),   // superseded too: deleted
		b(5, "0.1.32", "", ""),            // newest 3
		b(6, "0.1.33", "all", "active"),   // newest 3
		b(7, "0.1.34", "pilot", "active"), // newest 3
		b(8, "0.1.9", "", ""),             // older than 0.1.28 by version, not by text: deleted
		{ID: 9, Version: "0.1.10", OS: "windows", Arch: "aarch64", Active: true}, // the only build of its platform
	}
	got := oldBuilds(builds, 3, map[string]bool{"0.1.29": true})
	var versions []string
	for _, g := range got {
		versions = append(versions, g.Version)
	}
	if want := []string{"0.1.9", "0.1.28", "0.1.30", "0.1.31"}; !slices.Equal(versions, want) {
		t.Errorf("got %v, want %v", versions, want)
	}

	// A rollout nothing replaced stays, however old: devices may still be offered it.
	builds = []agentBuild{b(1, "1.0.0", "all", "active"), b(2, "1.1.0", "", ""), b(3, "1.2.0", "", "")}
	if got := oldBuilds(builds, 1, nil); len(got) != 1 || got[0].Version != "1.1.0" {
		t.Errorf("rollout in effect: got %v", got)
	}
	// 0 keeps every build.
	if got := oldBuilds(builds, 0, nil); got != nil {
		t.Errorf("keep 0: got %v", got)
	}
}
