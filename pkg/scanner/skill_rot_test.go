// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — skill_rot pipeline wiring tests
// =========================================================================
// Verifies the offline skill-rot detector is wired into the scanner
// pipeline (ScanArtifact → detectAll → scanSkillRot) and that findings
// carry rule ID, category, severity, layer, and remediation correctly.
// =========================================================================

package scanner

import (
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-scanner/pkg/artifacts"
	"github.com/aegisgatesecurity/aegisgate-scanner/pkg/detectors"
)

func TestScanSkillRotWiring(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		content string
		wantN   int
		wantSev detectors.Severity
	}{
		{
			name:    "SKILL.md unpinned escalates to medium",
			path:    "skills/report/SKILL.md",
			content: "run pip install foo",
			wantN:   1,
			wantSev: detectors.SeverityMedium,
		},
		{
			name:    "Dockerfile pinned install is quiet",
			path:    "Dockerfile",
			content: "RUN pip install foo==1.0",
			wantN:   0,
			wantSev: "",
		},
		{
			name:    "Dockerfile unpinned stays low",
			path:    "Dockerfile",
			content: "RUN pip install foo",
			wantN:   1,
			wantSev: detectors.SeverityLow,
		},
		{
			name:    "README code fence with pinned install is quiet",
			path:    "README.md",
			content: "## Install\n\n```\npip install foo==1.0\n```",
			wantN:   0,
			wantSev: "",
		},
	}

	s, err := New(ScanOptions{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	for _, tt := range tests {
		art := artifacts.Artifact{
			Path:    tt.path,
			Content: tt.content,
			Class:   artifacts.ClassGeneric,
		}
		findings := s.ScanArtifact(art, ScanOptions{})

		var rot []Finding
		for _, f := range findings {
			if f.Category == string(detectors.CategorySkillRot) {
				rot = append(rot, f)
			}
		}

		if len(rot) != tt.wantN {
			t.Errorf("%s: got %d skill_rot findings, want %d (all: %+v)", tt.name, len(rot), tt.wantN, findings)
			continue
		}
		if tt.wantN == 0 {
			continue
		}
		f := rot[0]
		if f.Severity != tt.wantSev {
			t.Errorf("%s: severity = %s, want %s", tt.name, f.Severity, tt.wantSev)
		}
		if f.RuleID == "" || f.RuleID != detectors.SkillRotUnpinnedRule && f.RuleID != detectors.SkillRotInstructionUnpinnedRule {
			t.Errorf("%s: unexpected rule ID %q", tt.name, f.RuleID)
		}
		if f.DetectionLayer != "structural" {
			t.Errorf("%s: layer = %q, want structural", tt.name, f.DetectionLayer)
		}
		if !strings.Contains(f.Remediation, "Pin this dependency reference") {
			t.Errorf("%s: missing skill-rot remediation: %q", tt.name, f.Remediation)
		}
		if f.Line < 1 || f.MatchedText == "" {
			t.Errorf("%s: bad location fields: %+v", tt.name, f)
		}
	}
}

// TestScanSkillRotSuppressedByDisableRules verifies the skill-rot findings
// respect the option-based DisableRules filter.
func TestScanSkillRotSuppressedByDisableRules(t *testing.T) {
	s, err := New(ScanOptions{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	art := artifacts.Artifact{
		Path:    "SKILL.md",
		Content: "run pip install foo",
		Class:   artifacts.ClassGeneric,
	}
	findings := s.ScanArtifact(art, ScanOptions{
		DisableRules: []string{detectors.SkillRotInstructionUnpinnedRule},
	})
	for _, f := range findings {
		if f.RuleID == detectors.SkillRotInstructionUnpinnedRule {
			t.Errorf("disabled rule still present: %+v", f)
		}
	}
}
