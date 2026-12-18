package artifacts

import (
	"os"
	"path/filepath"
	"testing"
)

// TestGitIgnoreStopsAtRepoBoundary: .gitignore files OUTSIDE the git
// repository are never consulted (git semantics). Regression for the
// 2026-12-18 dog-food gate catch: a parent workspace .gitignore ignoring
// "docs/" silently skipped every docs/ tree inside the scanned repo on
// machines with such a parent, while CI (no such parent) scanned them —
// environment-dependent detection bypass.
func TestGitIgnoreStopsAtRepoBoundary(t *testing.T) {
	// Layout: parent/ (with .gitignore ignoring docs/) containing repo/
	// (a git repo with its own .gitignore and a docs/file that must scan).
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	docs := filepath.Join(repo, "docs")
	if err := os.MkdirAll(docs, 0o755); err != nil {
		t.Fatal(err)
	}
	// Parent (OUTSIDE the repo) ignores docs/.
	if err := os.WriteFile(filepath.Join(parent, ".gitignore"), []byte("docs/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Repo is a git repo (marker dir).
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Repo's own gitignore must NOT be consulted against docs (it ignores logs only).
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("logs/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docs, "file.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	ms, err := LoadGitIgnoreHierarchy(repo)
	if err != nil {
		t.Fatal(err)
	}
	if IsIgnored("docs", true, ms) {
		t.Error("docs/ dir ignored by a PARENT workspace .gitignore — hierarchy climbed past the repo boundary (detection bypass)")
	}
	if IsIgnored("docs/file.md", false, ms) {
		t.Error("docs/file.md ignored by parent gitignore — must not be")
	}
	if !IsIgnored("logs", true, ms) {
		t.Error("repo's own gitignore should still be honored (logs/)")
	}
}
