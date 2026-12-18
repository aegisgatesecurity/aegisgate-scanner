package detectors

import "testing"

// TestSkillRotFloatingPin covers the advisory tier for declared-floating
// references (community-sourced 2026-12-18): @latest package pins and
// branch-pinned clones fire Info; true pins and the silent-unpinned class
// behave exactly as before; the advisory never double-fires with the
// unpinned rules.
func TestSkillRotFloatingPin(t *testing.T) {
	fire := map[string]string{
		"npx pkg@latest":                           SkillRotFloatingPinRule,
		"npm install @scope/pkg@latest":            SkillRotFloatingPinRule,
		"npx -y --package @microsoft/x@latest":     SkillRotFloatingPinRule, // the FP-fix shape: advisory now, not silence
		"yarn add tool@latest":                     SkillRotFloatingPinRule,
		"pnpm add @scope/tool@latest":              SkillRotFloatingPinRule,
		"git clone -b main https://github.com/o/r": SkillRotFloatingPinRule,
		"gh repo clone owner/repo --branch dev":    SkillRotFloatingPinRule,
	}
	for line, wantRule := range fire {
		got := DetectSkillRot(line)
		found := false
		for _, m := range got {
			if m.Category == wantRule && m.Severity == SeverityInfo {
				found = true
			}
			// double-fire guard: the unpinned rules must stay silent on
			// exactly these shapes.
			if m.Category == SkillRotUnpinnedRule || m.Category == SkillRotInstructionUnpinnedRule {
				t.Errorf("double fire: %q produced %s", line, m.Category)
			}
		}
		if !found {
			t.Errorf("floating pin did not fire: %q -> %+v", line, got)
		}
	}

	quiet := []string{
		"npm install @scope/pkg@1.2.3",                   // true pin
		"git clone https://github.com/o/r#abcdef1234567", // commit fragment = true pin, no advisory
		"git clone https://github.com/o/r?ref=abcdef123", // ?ref= = true pin, no advisory
		"npm install pkg",                                // silent-unpinned fires the MAIN rule (tested elsewhere), never floating
	}
	for _, line := range quiet {
		for _, m := range DetectSkillRot(line) {
			if m.Category == SkillRotFloatingPinRule {
				t.Errorf("floating advisory fired on non-floating shape: %q -> %+v", line, m)
			}
		}
	}

	// The silent-unpinned class still fires the main rule, not the advisory.
	if got := DetectSkillRot("npm install pkg"); len(got) == 0 || got[0].Category != SkillRotUnpinnedRule {
		t.Errorf("unpinned rule regressed: %q -> %+v", "npm install pkg", got)
	}

	// Instruction-file context: advisory stays Info (no escalation).
	instr := DetectSkillRotInFile("SKILL.md", "git clone -b main https://github.com/o/r")
	for _, m := range instr {
		if m.Category == SkillRotFloatingPinRule && m.Severity != SeverityInfo {
			t.Errorf("floating advisory escalated in instruction file: %+v", m)
		}
	}
}
