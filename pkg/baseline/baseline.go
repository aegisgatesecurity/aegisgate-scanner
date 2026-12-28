// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — Baseline Suppression
// =========================================================================
//
// Provides baseline file support for suppressing known/accepted findings.
// A baseline file stores findings that have been reviewed and accepted.
// During scanning, findings matching baseline entries are filtered out,
// allowing CI to fail only on NEW findings.
//
// Baseline file format (.aegisgate-baseline.json):
//   {
//     "version": 2,
//     "generated_at": "2026-10-11T12:00:00Z",
//     "entries": [
//       {
//         "rule_id": "secret_aws_key",
//         "artifact": "config/production.yml",
//         "line": 42,
//         "match_sha256": "…sha256 of the matched text…"
//       }
//     ]
//   }
//
// v1 entries (no match_sha256) are accepted unchanged and remain
// line-anchored only.
//
// ANCHORING (tuned 2026-12-28 after three line-shift incidents):
// Primary anchor is (rule_id, artifact, line) — exact and strict. When an
// entry carries a match_sha256, a finding may also be suppressed on the
// content anchor (rule_id, artifact, match_sha256) regardless of line
// position, so documentation edits that insert or remove lines above a
// baselined region no longer re-fail adjudicated findings (the CHANGELOG
// head-insert incident of 1.11.0, the README insert of 1.11.1, and the
// site blog-prose incident, all 2026-12). A genuinely NEW finding with
// different matched text still fails the gate. Residual tradeoff, stated:
// a new finding whose matched text is byte-identical to a baselined one
// (e.g. a second identical example URL in the same file) is suppressed by
// the content anchor; primary line anchors still cover the exact-position
// case. Reasons remain mandatory by review discipline.
//
// Usage:
//   aegisgate-scanner scan . --baseline .aegisgate-baseline.json
//   aegisgate-scanner scan . --generate-baseline .aegisgate-baseline.json
//
// =========================================================================

package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/aegisgatesecurity/aegisgate-scanner/pkg/scanner"
)

// ---------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------

const Version = 2

// Entry represents a single suppressed finding in the baseline.
type Entry struct {
	RuleID   string `json:"rule_id"`
	Artifact string `json:"artifact"`
	Line     int    `json:"line"`
	// Reason documents WHY the finding is accepted (the gitleaks.toml
	// convention: an accept-list without reasons is a quiet allowlist).
	// Set by hand after --generate-baseline; preserved on load/save round-trips.
	Reason string `json:"reason,omitempty"`
	// MatchSHA256 anchors the entry to the CONTENT of the matched text,
	// tolerating line shifts from document edits. Empty for v1 entries.
	MatchSHA256 string `json:"match_sha256,omitempty"`
}

// Baseline holds the complete baseline file content.
type Baseline struct {
	Version     int       `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	Entries     []Entry   `json:"entries"`
}

// ---------------------------------------------------------------------
// Loading and saving
// ---------------------------------------------------------------------

// Load reads a baseline file from the given path.
// Returns an empty baseline if the file does not exist (no error).
// v1 files are loaded and their entries remain line-anchored only.
func Load(path string) (*Baseline, error) {
	if path == "" {
		return &Baseline{Entries: []Entry{}}, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &Baseline{Entries: []Entry{}}, nil
		}
		return nil, fmt.Errorf("read baseline file %s: %w", path, err)
	}

	var bl Baseline
	if err := json.Unmarshal(data, &bl); err != nil {
		return nil, fmt.Errorf("parse baseline file %s: %w", path, err)
	}

	if bl.Version != 1 && bl.Version != Version {
		return nil, fmt.Errorf("baseline version mismatch: file has %d, expected 1 or %d", bl.Version, Version)
	}

	if bl.Entries == nil {
		bl.Entries = []Entry{}
	}

	return &bl, nil
}

// Save writes the baseline to the given path.
func (b *Baseline) Save(path string) error {
	b.Version = Version
	b.GeneratedAt = time.Now().UTC()

	// Sort entries for deterministic output.
	sort.Slice(b.Entries, func(i, j int) bool {
		if b.Entries[i].Artifact != b.Entries[j].Artifact {
			return b.Entries[i].Artifact < b.Entries[j].Artifact
		}
		if b.Entries[i].RuleID != b.Entries[j].RuleID {
			return b.Entries[i].RuleID < b.Entries[j].RuleID
		}
		return b.Entries[i].Line < b.Entries[j].Line
	})

	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal baseline: %w", err)
	}

	if err := os.WriteFile(path, data, 0600); err != nil { //nosec G306 -- baseline contains security findings
		return fmt.Errorf("write baseline file %s: %w", path, err)
	}

	return nil
}

// ---------------------------------------------------------------------
// Generation from scan results
// ---------------------------------------------------------------------

// HashMatchText returns the hex sha256 of a finding's matched text,
// the content anchor for v2 baseline entries.
func HashMatchText(matchedText string) string {
	h := sha256.Sum256([]byte(matchedText))
	return hex.EncodeToString(h[:])
}

// FromScanResult creates a baseline from a scan result.
// All current findings are added as baseline entries with content
// anchors. Reasons are left empty — CI-mode discipline requires each
// entry to get its reason by hand before the baseline is committed
// (a finding you cannot explain is a finding you have not accepted).
func FromScanResult(result *scanner.ScanResult) *Baseline {
	bl := &Baseline{
		Version:     Version,
		GeneratedAt: time.Now().UTC(),
		Entries:     []Entry{},
	}

	for _, f := range result.Findings {
		bl.Entries = append(bl.Entries, Entry{
			RuleID:      f.RuleID,
			Artifact:    f.Artifact,
			Line:        f.Line,
			MatchSHA256: HashMatchText(f.MatchedText),
		})
	}

	return bl
}

// ---------------------------------------------------------------------
// Filtering
// ---------------------------------------------------------------------

// entryKey creates a unique key for a baseline entry (line anchor).
func entryKey(ruleID, artifact string, line int) string {
	return fmt.Sprintf("%s|%s|%d", ruleID, artifact, line)
}

// contentKey creates the content-anchor key for an entry.
func contentKey(ruleID, artifact, matchSHA string) string {
	return fmt.Sprintf("%s|%s|%s", ruleID, artifact, matchSHA)
}

// IsSuppressed checks if a finding matches a baseline entry.
// Primary anchor: (rule_id, artifact, line) — exact.
// Content fallback: when the entry carries a match_sha256, a finding
// with the same (rule_id, artifact, matched-text hash) is suppressed
// regardless of line position, tolerating document line shifts.
func (b *Baseline) IsSuppressed(ruleID, artifact string, line int, matchedText string) bool {
	if b == nil || len(b.Entries) == 0 {
		return false
	}
	lineKey := entryKey(ruleID, artifact, line)
	cKey := contentKey(ruleID, artifact, HashMatchText(matchedText))
	for _, e := range b.Entries {
		if entryKey(e.RuleID, e.Artifact, e.Line) == lineKey {
			return true
		}
		if e.MatchSHA256 != "" && contentKey(e.RuleID, e.Artifact, e.MatchSHA256) == cKey {
			return true
		}
	}
	return false
}

// Filter removes findings that match baseline entries.
// Returns the filtered findings and a count of suppressed findings.
func (b *Baseline) Filter(findings []scanner.Finding) ([]scanner.Finding, int) {
	if b == nil || len(b.Entries) == 0 {
		return findings, 0
	}

	filtered := make([]scanner.Finding, 0, len(findings))
	suppressed := 0

	for _, f := range findings {
		if b.IsSuppressed(f.RuleID, f.Artifact, f.Line, f.MatchedText) {
			suppressed++
			continue
		}
		filtered = append(filtered, f)
	}

	return filtered, suppressed
}
