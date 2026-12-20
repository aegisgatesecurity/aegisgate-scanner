package scanpaths

import (
	"os"
	"path/filepath"
	"testing"
)

// writeFixture creates file at dir/rel with content, making parent dirs.
func writeFixture(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAgentConfigCandidates_LabelsPreserveBaseNames(t *testing.T) {
	c := AgentConfigCandidates("/home/alice", "/work/proj")
	labels := map[string]bool{}
	for _, x := range c {
		labels[x.Label] = true
	}
	// The detectors' instruction-file grammar classifies on the last path
	// segment and a contains-check for codex; labels must keep both intact.
	for _, want := range []string{"~/.claude/CLAUDE.md", "~/.codex/config.toml", "AGENTS.md", "CLAUDE.md", ".cursorrules", ".codex/config.toml", ".mcp.json"} {
		if !labels[want] {
			t.Errorf("missing candidate label %q; got %v", want, labels)
		}
	}
	// No home==root duplication.
	if c[0].Abs == c[3].Abs {
		t.Errorf("home and root candidates collide unexpectedly")
	}
}

func TestAgentConfigFiles_OnlyExisting(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()
	writeFixture(t, home, ".claude/CLAUDE.md", "# global instructions\n")
	writeFixture(t, root, "AGENTS.md", "# project agents\n")
	writeFixture(t, root, ".mcp.json", "{}\n")

	got := AgentConfigFiles(home, root)
	found := map[string]bool{}
	for _, x := range got {
		found[x.Label] = true
	}
	for _, want := range []string{"~/.claude/CLAUDE.md", "AGENTS.md", ".mcp.json"} {
		if !found[want] {
			t.Errorf("existing file %q not returned; got %v", want, found)
		}
	}
	// Absent paths must be omitted, not error.
	if found["~/.codex/config.toml"] {
		t.Errorf("absent path ~/.codex/config.toml returned")
	}
	if len(got) != 3 {
		t.Errorf("expected exactly 3 existing files, got %d (%v)", len(got), found)
	}
}

func TestAgentConfigFiles_EmptyMachineIsNormal(t *testing.T) {
	got := AgentConfigFiles(t.TempDir(), t.TempDir())
	if len(got) != 0 {
		t.Errorf("machine with no agent configs must return empty, got %v", got)
	}
}

func TestAgentConfigFiles_HomeEqualsRootDedup(t *testing.T) {
	// Scanning $HOME itself: .codex/config.toml appears as both a home and a
	// root candidate — must collapse to one.
	d := t.TempDir()
	writeFixture(t, d, ".codex/config.toml", "x = 1\n")
	got := AgentConfigFiles(d, d)
	target := filepath.Join(d, ".codex", "config.toml")
	n := 0
	for _, x := range got {
		if x.Abs == target {
			n++
		}
	}
	if n != 1 {
		t.Errorf("duplicate candidate not deduped: %d copies of %s", n, target)
	}
}
