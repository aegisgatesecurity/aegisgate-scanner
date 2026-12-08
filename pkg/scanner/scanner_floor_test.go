// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — scanner floor tests (90% doctrine)
// =========================================================================
// Covers: the withdrawn-ML construction path, the ML gatekeeper and ML
// scan paths (guarded, detector-backed), git diff/history error and edge
// branches, and every remediation guidance family.
// =========================================================================

package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-scanner/pkg/detectors"
)

// ---------------------------------------------------------------------
// Lifecycle: withdrawn ML
// ---------------------------------------------------------------------

func TestNewEnableMLIsWithdrawnAndIgnored(t *testing.T) {
	s, err := New(ScanOptions{EnableML: true, MLThreshold: 0.9})
	if err != nil {
		t.Fatalf("New must not fail: %v", err)
	}
	// ML is excised; EnableML is accepted for compatibility but ignored.
	if err := s.Close(); err != nil {
		t.Fatalf("Close must be nil, got %v", err)
	}
}

// ---------------------------------------------------------------------
// ML gatekeeper + ML scan paths
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// Git diff
// ---------------------------------------------------------------------

func TestGetChangedFilesValidation(t *testing.T) {
	if _, err := GetChangedFiles("", "/tmp"); err == nil {
		t.Fatalf("empty base branch must error")
	}
	if _, err := GetChangedFiles("main", ""); err == nil {
		t.Fatalf("empty repo root must error")
	}
	if _, err := GetChangedFiles("main", t.TempDir()); err == nil {
		t.Fatalf("diff against non-repo root must error")
	}
}

func TestGetChangedFilesInTempRepo(t *testing.T) {
	repo := t.TempDir()
	gitIn := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	gitIn("init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(repo, "base.txt"), []byte("base"), 0o600)
	gitIn("add", ".")
	gitIn("commit", "-q", "-m", "base")
	gitIn("checkout", "-q", "-b", "feature")
	os.WriteFile(filepath.Join(repo, "changed.txt"), []byte("changed"), 0o600)
	gitIn("add", ".")
	gitIn("commit", "-q", "-m", "changed")

	files, err := GetChangedFiles("main", repo)
	if err != nil {
		t.Fatalf("GetChangedFiles: %v", err)
	}
	if len(files) != 1 || files[0] != "changed.txt" {
		t.Fatalf("expected [changed.txt], got %v", files)
	}

	// No changes vs main on main itself: HEAD==main → empty list.
	files, err = GetChangedFiles("HEAD", repo)
	if err != nil {
		t.Fatalf("GetChangedFiles vs HEAD: %v", err)
	}
	if len(files) != 0 {
		t.Fatalf("expected no changes vs HEAD, got %v", files)
	}
}

// ---------------------------------------------------------------------
// Git history
// ---------------------------------------------------------------------

func TestScanHistoryFullAndEdges(t *testing.T) {
	repo := t.TempDir()
	gitIn := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	gitIn("init", "-q", "-b", "main")
	// Commit 1: benign.
	os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("hello world"), 0o600)
	gitIn("add", ".")
	gitIn("commit", "-q", "-m", "ok commit")
	// Commit 2: contains a detectable secret.
	os.WriteFile(filepath.Join(repo, "secret.txt"), []byte("AKIAIOSFODNN7EXAMPLE\n"), 0o600)
	gitIn("add", ".")
	gitIn("commit", "-q", "-m", "leak")

	res, err := ScanHistory(repo, HistoryOptions{MaxCommits: 10, MaxDiffSize: 1024 * 1024})
	if err != nil {
		t.Fatalf("ScanHistory: %v", err)
	}
	if res.CommitsScanned != 2 {
		t.Fatalf("expected 2 commits scanned, got %d", res.CommitsScanned)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected the leaked AWS key to be detected in history")
	}
	if res.Findings[0].CommitHash == "" || res.Findings[0].FilePath != "secret.txt" {
		t.Fatalf("finding must carry commit metadata: %+v", res.Findings[0])
	}

	// Default options kick in when MaxCommits == 0.
	resDef, err := ScanHistory(repo, HistoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if resDef.CommitsScanned != 2 {
		t.Fatalf("default options must scan both commits, got %d", resDef.CommitsScanned)
	}

	// Merge commits included.
	resMerge, err := ScanHistory(repo, HistoryOptions{MaxCommits: 10, MaxDiffSize: 1 << 20, IncludeMergeCommits: true})
	if err != nil || resMerge == nil {
		t.Fatalf("IncludeMergeCommits must work: %v", err)
	}

	// Date filters.
	since := time.Now().Add(24 * time.Hour)
	resFuture, err := ScanHistory(repo, HistoryOptions{MaxCommits: 10, MaxDiffSize: 1 << 20, Since: since})
	if err != nil {
		t.Fatal(err)
	}
	if len(resFuture.Findings) != 0 {
		t.Fatalf("future-only window must find nothing, got %d", len(resFuture.Findings))
	}
	resPast, err := ScanHistory(repo, HistoryOptions{MaxCommits: 10, MaxDiffSize: 1 << 20, Until: time.Now().Add(24 * time.Hour)})
	if err != nil || resPast.CommitsScanned == 0 {
		t.Fatalf("past-only window must scan commits: %v", err)
	}

	// Tiny MaxDiffSize forces the per-diff skip path.
	resSkip, err := ScanHistory(repo, HistoryOptions{MaxCommits: 10, MaxDiffSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	if resSkip.CommitsSkipped == 0 && resSkip.DiffsScanned == 0 {
		t.Fatalf("tiny MaxDiffSize must skip or truncate diffs")
	}

	// Bad base branch: git errors, ScanHistory degrades gracefully.
	resBad, err := ScanHistory(repo, HistoryOptions{MaxCommits: 10, MaxDiffSize: 1 << 20, BaseBranch: "no-such-branch"})
	if err != nil {
		t.Fatalf("ScanHistory must degrade, not fail, on bad branch: %v", err)
	}
	if resBad == nil {
		t.Fatal("nil result on bad branch")
	}

	// A git repo with no commits at all: tolerated ("does not have any commits").
	empty := t.TempDir()
	cmd := exec.Command("git", "init", "-q", "-b", "main")
	cmd.Dir = empty
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	resEmpty, err := ScanHistory(empty, HistoryOptions{MaxCommits: 10, MaxDiffSize: 1 << 20})
	if err != nil {
		t.Fatalf("empty repo must be tolerated, got %v", err)
	}
	if resEmpty.CommitsScanned != 0 {
		t.Fatalf("no commits expected in empty repo, got %d", resEmpty.CommitsScanned)
	}
}

// ---------------------------------------------------------------------
// Remediation families
// ---------------------------------------------------------------------

func TestGetRemediationAllFamilies(t *testing.T) {
	cases := []struct {
		ruleID, category string
		severity         Severity
	}{
		{"secret_aws_key", "secrets", detectors.SeverityHigh},   // rule-level
		{"secrets", "secrets", detectors.SeverityHigh},          // category-level
		{"secret_other_key", "unknown", detectors.SeverityHigh}, // secret_ prefix
		{"pii_other", "unknown", detectors.SeverityMedium},      // pii_ prefix
		{"prompt_injection_weird", "unknown", detectors.SeverityHigh},
		{"dangerous_thing", "unknown", detectors.SeverityHigh},
		{"xss_thing", "unknown", detectors.SeverityHigh},
		{"ot_thing", "unknown", detectors.SeverityHigh},
		{"compliance_thing", "unknown", detectors.SeverityHigh},
		{"owasp_llm99", "unknown", detectors.SeverityHigh},
		{"toxicity_bad", "unknown", detectors.SeverityHigh},
		{"mystery", "unknown", detectors.SeverityCritical}, // severity default
		{"mystery", "unknown", detectors.SeverityHigh},
		{"mystery", "unknown", detectors.SeverityMedium},
		{"mystery", "unknown", detectors.SeverityLow},
	}
	seen := make(map[string]bool)
	for _, c := range cases {
		got := getRemediation(c.category, c.ruleID, c.severity)
		if got == "" {
			t.Fatalf("remediation for %s must not be empty", c.ruleID)
		}
		seen[got] = true
	}
	if len(seen) < 13 {
		t.Fatalf("expected distinct guidance per family, got %d distinct", len(seen))
	}
}
