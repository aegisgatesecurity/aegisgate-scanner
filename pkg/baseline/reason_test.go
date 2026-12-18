package baseline

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReasonRoundTrip: the Reason field survives load/save round-trips, so
// hand-written accept explanations are never silently dropped when a
// baseline is regenerated or reloaded (CI-mode discipline: every entry
// carries its why).
func TestReasonRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bl.json")
	bl := &Baseline{
		Version:     Version,
		GeneratedAt: time.Now().UTC(),
		Entries: []Entry{
			{RuleID: "pii_dob", Artifact: "docs/example.md", Line: 12, Reason: "ISO dates in published security docs; DOB regex known noise class"},
			{RuleID: "skill_rot_unpinned_ref", Artifact: "CHANGELOG.md", Line: 40}, // no reason yet — hand review pending
		},
	}
	// Save sorts bl.Entries in place — capture the expected reason BEFORE.
	expected := bl.Entries[0].Reason
	if err := bl.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(loaded.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(loaded.Entries))
	}
	byRule := map[string]Entry{}
	for _, e := range loaded.Entries {
		byRule[e.RuleID] = e
	}
	if byRule["pii_dob"].Reason != expected {
		t.Errorf("reason lost on round-trip: %q", byRule["pii_dob"].Reason)
	}
	if byRule["skill_rot_unpinned_ref"].Reason != "" {
		t.Errorf("empty reason should stay empty, got %q", byRule["skill_rot_unpinned_ref"].Reason)
	}
	// Old baselines without reasons still load (backward compatible).
	old := `{"version":1,"generated_at":"2026-01-01T00:00:00Z","entries":[{"rule_id":"x","artifact":"a","line":1}]}`
	path2 := filepath.Join(dir, "old.json")
	if err := os.WriteFile(path2, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	l2, err := Load(path2)
	if err != nil {
		t.Fatalf("legacy baseline failed to load: %v", err)
	}
	if len(l2.Entries) != 1 || l2.Entries[0].Reason != "" {
		t.Errorf("legacy entry wrong: %+v", l2.Entries)
	}
}
