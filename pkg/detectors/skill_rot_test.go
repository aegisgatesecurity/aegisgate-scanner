// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — skill_rot detector tests (fixture corpus)
// =========================================================================
// Red-then-green corpus for the offline skill-rot detector:
//
//   (a) pinned references that must NOT fire
//   (b) unpinned references that MUST fire (Low by default)
//   (c) noise set that must NOT fire (flags, subcommands, templates, URLs)
//   (d) instruction-context escalation (Medium) and non-escalation
//
// AIR-GAP DOCTRINE: the detector is pure offline static analysis. These
// tests run with no network access by construction.
// =========================================================================

package detectors

import (
	"strings"
	"testing"
)

// TestSkillRotPinnedRefsDoNotFire is fixture class (a): every reference here
// carries an explicit pin (==X, >=X, ~=X, @version, @latest, #commit-hash,
// --branch tag, ^range, [X,Y]) and must produce zero findings.
func TestSkillRotPinnedRefsDoNotFire(t *testing.T) {
	tests := []string{
		"pip install foo==1.2.3",
		"pip install 'foo>=1.0'",
		"pip3 install foo~=1.0",
		"pip install foo>=1.2,<2.0",
		"pip install foo >= 1.0", // space-separated constraint
		"pip install 'foo >= 1.0'",
		"pip install foo[extra]==1.0",
		"uv pip install foo==2.0",
		"npm install foo@2.0.0",
		"npm install foo@latest",
		"pnpm add foo@^2.1.0",
		"yarn add foo@1.2.3",
		"npx foo@latest",
		"git clone https://github.com/octocat/Hello-World.git#c0ffee1234567890abcdef",
		"git clone --branch v1.2.3 https://github.com/octocat/Hello-World.git",
		"git clone git@github.com:octocat/Hello-World.git#v2.0.0",
		"gh repo clone cli/cli -- --branch v0.14.0",
	}
	for _, text := range tests {
		matches := DetectSkillRotInFile("Dockerfile", text)
		// The floating-pin advisory (Info) intentionally fires on @latest
		// and branch-clone shapes (2026-12-18 advisory tier); what must
		// stay quiet are the UNPINNED rules on pinned references.
		for _, m := range matches {
			if m.Category != SkillRotFloatingPinRule {
				t.Errorf("pinned ref %q fired %s: %+v", text, m.Category, matches)
			}
		}
	}
}

// TestSkillRotUnpinnedRefsFireLow is fixture class (b): unpinned references
// must fire exactly once, Low severity (in a non-instruction context).
func TestSkillRotUnpinnedRefsFireLow(t *testing.T) {
	tests := []struct {
		text string
		want string // expected dependency reference substring
	}{
		{"pip install azure-identity", "azure-identity"},
		{"pip3 install anthropic", "anthropic"},
		{"pip install openai && python app.py", "openai"},
		{"uv pip install openai", "openai"},
		{"npm install @azure/identity", "@azure/identity"},
		{"npm i @github/copilot-sdk", "@github/copilot-sdk"},
		{"pnpm add arize-phoenix", "arize-phoenix"},
		{"npx arize-ax-cli report", "arize-ax-cli"},
		{"yarn add openai", "openai"},
		{"git clone https://github.com/octocat/Hello-World.git", "https://github.com/octocat/Hello-World.git"},
		{"git clone git@github.com:octocat/Hello-World.git", "git@github.com:octocat/Hello-World.git"},
		{"gh repo clone cli/cli", "cli/cli"},
		{"npm install -g typescript", "typescript"}, // -g is a boolean flag, not the ref
	}
	for _, tt := range tests {
		matches := DetectSkillRotInFile("Dockerfile", tt.text)
		if len(matches) != 1 {
			t.Errorf("unpinned ref %q: got %d findings, want 1: %+v", tt.text, len(matches), matches)
			continue
		}
		m := matches[0]
		if m.Severity != SeverityLow {
			t.Errorf("unpinned ref %q in Dockerfile: severity = %s, want low", tt.text, m.Severity)
		}
		if m.Category != SkillRotUnpinnedRule {
			t.Errorf("unpinned ref %q: rule = %q, want %q", tt.text, m.Category, SkillRotUnpinnedRule)
		}
		if !strings.Contains(m.Value, tt.want) {
			t.Errorf("unpinned ref %q: value %q does not contain %q", tt.text, m.Value, tt.want)
		}
		if m.Index < 0 || m.End <= m.Index || m.End > len(tt.text) {
			t.Errorf("unpinned ref %q: bad offsets %d..%d for len %d", tt.text, m.Index, m.End, len(tt.text))
		}
		if m.Confidence <= 0 || m.Confidence > 1 {
			t.Errorf("unpinned ref %q: confidence out of range: %f", tt.text, m.Confidence)
		}
	}
}

// TestSkillRotNoiseSetDoesNotFire is fixture class (c): subcommand/flag
// tokens, template variables, placeholders, bare URLs, and invalid names
// must not produce findings.
func TestSkillRotNoiseSetDoesNotFire(t *testing.T) {
	tests := []string{
		// Bare commands with no package token.
		"npm install",
		"npm install --save-dev",
		"npm run build",
		"npm test",
		"yarn install",
		"pip list",
		"npm i",
		// Subcommand/flag tokens in the ref position.
		"pip install -U pip",
		"npm install add", // subcommand token, not a package
		"npx npm",         // package-manager name as ref
		"pip install -r requirements.txt",
		"pip install -e .",
		"pip install -t /usr/local/lib .", // flag with value, then invalid path
		"npm install --registry https://registry.npmjs.org/",
		"yarn add --cwd ./subproject", // flag with value
		// Template variables and placeholders.
		"npm install $PKG_NAME",
		"npm install ${PKG_NAME}",
		"npm install {{PACKAGE_NAME}}",
		"npm install <package-name>",
		"git clone $REPO_URL",
		"git clone {{REPO_URL}}",
		// Bare URL in package position.
		"npm install https://evil.example.com/pkg.tgz",
		// Invalid names / paths.
		"npm i ab",            // length <= 2
		"pip install ./local", // relative path
		"pip install ../local",
		"git clone ./local",
		"git clone /absolute/path",
		// Trailing junk / shell separators without a ref.
		"you should install the npm package for your project",
	}
	for _, text := range tests {
		matches := DetectSkillRotInFile("Dockerfile", text)
		if len(matches) != 0 {
			t.Errorf("noise %q fired %d findings: %+v", text, len(matches), matches)
		}
	}
}

// TestSkillRotInstructionContextEscalation is fixture class (d): unpinned
// refs in agent-instruction files fire Medium; pinned refs in Dockerfiles /
// READMEs fire nothing; unpinned Dockerfile RUN lines stay Low.
func TestSkillRotInstructionContextEscalation(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		text     string
		wantRule string
		wantSev  Severity
		wantN    int
	}{
		{"SKILL.md with run-pip fires Medium", "SKILL.md", "run pip install foo", SkillRotInstructionUnpinnedRule, SeverityMedium, 1},
		{"nested SKILL.md fires Medium", "skills/report/SKILL.md", "npm install @azure/identity", SkillRotInstructionUnpinnedRule, SeverityMedium, 1},
		{"CLAUDE.md fires Medium", "CLAUDE.md", "pip install azure-identity", SkillRotInstructionUnpinnedRule, SeverityMedium, 1},
		{"AGENTS.md fires Medium", "AGENTS.md", "run npm install @github/copilot-sdk", SkillRotInstructionUnpinnedRule, SeverityMedium, 1},
		{".cursorrules fires Medium", ".cursorrules", "npx arize-ax-cli", SkillRotInstructionUnpinnedRule, SeverityMedium, 1},
		{".codex/config.toml fires Medium", ".codex/config.toml", "pip3 install anthropic", SkillRotInstructionUnpinnedRule, SeverityMedium, 1},
		{"Dockerfile pinned fires nothing", "Dockerfile", "RUN pip install foo==1.0", "", "", 0},
		{"README code-fence pinned fires nothing", "README.md", "```\npip install foo==1.0\n```", "", "", 0},
		{"Dockerfile unpinned stays Low", "Dockerfile", "RUN pip install foo", SkillRotUnpinnedRule, SeverityLow, 1},
		{"GitHub Actions run key stays Low", ".github/workflows/ci.yml", "- run: pip install foo", SkillRotUnpinnedRule, SeverityLow, 1},
		{"README soft-instruction phrase escalates", "docs/setup.md", "Please run pip install foo", SkillRotInstructionUnpinnedRule, SeverityMedium, 1},
		{"README you-should escalates", "README.md", "You should npm install @azure/identity", SkillRotInstructionUnpinnedRule, SeverityMedium, 1},
	}
	for _, tt := range tests {
		matches := DetectSkillRotInFile(tt.path, tt.text)
		if len(matches) != tt.wantN {
			t.Errorf("%s: got %d findings, want %d: %+v", tt.name, len(matches), tt.wantN, matches)
			continue
		}
		if tt.wantN == 0 {
			continue
		}
		m := matches[0]
		if m.Category != tt.wantRule {
			t.Errorf("%s: rule = %q, want %q", tt.name, m.Category, tt.wantRule)
		}
		if m.Severity != tt.wantSev {
			t.Errorf("%s: severity = %s, want %s", tt.name, m.Severity, tt.wantSev)
		}
	}
}

// TestSkillRotInstructionPaths verifies the instruction-path classifier.
func TestSkillRotInstructionPaths(t *testing.T) {
	yes := []string{
		"SKILL.md",
		"skill.md", // case-insensitive
		"agent/skills/csv/SKILL.md",
		"CLAUDE.md",
		"AGENTS.md",
		".cursorrules",
		".codex/config.toml",
		"sub/.codex/config.toml",
	}
	no := []string{
		"Dockerfile",
		"README.md",
		"package.json",
		"config.toml",      // not under .codex
		"docs/config.toml", // not under .codex
		"SKILL.md.bak",     // wrong basename
		"MYSKILL.md",       // wrong basename
		"skills.md",        // not SKILL.md
		"requirements.txt",
	}
	for _, p := range yes {
		if !IsSkillRotInstructionPath(p) {
			t.Errorf("IsSkillRotInstructionPath(%q) = false, want true", p)
		}
	}
	for _, p := range no {
		if IsSkillRotInstructionPath(p) {
			t.Errorf("IsSkillRotInstructionPath(%q) = true, want false", p)
		}
	}
}

// TestSkillRotEmptyAndBenign verifies quiet behavior on empty and plain text.
func TestSkillRotEmptyAndBenign(t *testing.T) {
	if got := DetectSkillRot(""); len(got) != 0 {
		t.Errorf("empty content fired %d findings", len(got))
	}
	if got := DetectSkillRotInFile("SKILL.md", ""); len(got) != 0 {
		t.Errorf("empty content fired %d findings", len(got))
	}
	if got := DetectSkillRot("the weather is nice today"); len(got) != 0 {
		t.Errorf("benign text fired %d findings", len(got))
	}
}

// TestSkillRotCorpusLikeSkill reproduces the empirical corpus class: a
// realistic SKILL.md body with several unpinned refs must fire Medium once
// per reference, with the baseline top names extracted.
func TestSkillRotCorpusLikeSkill(t *testing.T) {
	skill := `---
name: report-generator
---

# Report Generator

## Setup

Install the dependencies:

    pip install azure-identity
    npm install @azure/identity

Then run the tool:

    npx arize-ax-cli generate --out report.md

Clone the reference repo:

    git clone https://github.com/octocat/Hello-World.git

## Notes

Pinned installs are fine: pip install anthropic==0.40.0
`
	matches := DetectSkillRotInFile("skills/report/SKILL.md", skill)
	if len(matches) != 4 {
		t.Fatalf("corpus-like SKILL.md: got %d findings, want 4: %+v", len(matches), matches)
	}
	wants := []string{"azure-identity", "@azure/identity", "arize-ax-cli", "Hello-World.git"}
	for i, w := range wants {
		if !strings.Contains(matches[i].Value, w) {
			t.Errorf("finding %d value %q does not contain %q", i, matches[i].Value, w)
		}
		if matches[i].Severity != SeverityMedium {
			t.Errorf("finding %d severity = %s, want medium", i, matches[i].Severity)
		}
	}
}

// TestSkillRotCategoryConstant verifies the category constant consistency.
func TestSkillRotCategoryConstant(t *testing.T) {
	if CategorySkillRot != "skill-rot" {
		t.Errorf("CategorySkillRot = %s, want skill-rot", CategorySkillRot)
	}
}

// TestSkillRotScopedPinnedNoFire is the regression test for the 2026-12-18
// random-50 adjudication finding: scoped packages pinned via @version/@latest
// through the npx --package flag form misfired as unpinned because the pin
// check read the FIRST @ (the scope sigil at position 0) instead of the LAST.
func TestSkillRotScopedPinnedNoFire(t *testing.T) {
	quiet := []string{
		"npx -y --package @microsoft/m365-copilot-eval@latest",
		"npx --package @scope/tool@2.1.0 -y @scope/tool",
		"npm install @scope/pkg@1.2.3",
		"npx @scope/pkg@latest",
	}
	for _, line := range quiet {
		for _, m := range DetectSkillRot(line) {
			// @latest shapes may carry the floating-pin advisory (Info);
			// the unpinned rules must stay silent on all pinned forms.
			if m.Category != SkillRotFloatingPinRule {
				t.Errorf("pinned scoped ref fired: %q -> %+v", line, m)
			}
		}
	}
	fire := "npx -y --package @microsoft/m365-copilot-eval"
	if got := DetectSkillRot(fire); len(got) != 1 {
		t.Errorf("unpinned scoped ref did not fire: %q -> %+v", fire, got)
	}
}
