// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — Skill Rotsquatting Detection (Layer 1, offline)
// =========================================================================
//
// Detects unpinned dependency references in scanned content — the exposure
// that "skill rotsquatting" (Bloom Security, 2026-12-17) exploits: registry
// names inside AI-agent instruction files (SKILL.md, CLAUDE.md, AGENTS.md,
// .cursorrules, .codex/config.toml, README-style instruction files) are
// resolved at execution time, so an unpinned reference is an open slot a
// squatter can claim.
//
// AIR-GAP DOCTRINE (founder-ruled): this detector is 100% offline/static.
// It never makes network calls, never probes registries, never
// auto-updates anything. Registry verification is out of scope entirely.
//
// Severity model (Layer 1 exposure/hygiene, not an exploit):
//   - Low:   unpinned reference in ordinary content (Dockerfiles, README
//            code fences, CI configs, prose).
//   - Medium: unpinned reference in agent-instruction context — either the
//            file is an instruction file (SKILL.md, CLAUDE.md, AGENTS.md,
//            .cursorrules, .codex/config.toml) or the install line carries
//            instruction language (the agent_poisoning Pattern 2 approach:
//            instruction-language prefixes distinguish agent-directed
//            installs from legitimate package.json/Dockerfile installs).
//
// Noise discipline (precision over recall): subcommand/flag tokens are
// never treated as package names, template variables ($VAR, {{...}},
// <placeholder>) are ignored, bare URLs in package position are ignored,
// and names must validate against the package-name grammar.
// =========================================================================

package detectors

import (
	"regexp"
	"strings"
)

// Skill-rot rule identifiers (reported as Match.Category / Finding.RuleID).
const (
	// SkillRotUnpinnedRule fires for an unpinned dependency reference in
	// ordinary (non-instruction) content. Severity: Low.
	SkillRotUnpinnedRule = "skill_rot_unpinned_ref"

	// SkillRotInstructionUnpinnedRule fires for an unpinned dependency
	// reference that an AI agent will resolve at execution time (instruction
	// file or instruction-language context). Severity: Medium.
	SkillRotInstructionUnpinnedRule = "skill_rot_instruction_unpinned_ref"
)

// skillRotCommandRe matches dependency-fetching commands. The reference
// token is parsed separately (flags skipped) so that the package/ref
// position can be validated precisely.
var skillRotCommandRe = regexp.MustCompile(`(?i)\b(?:uv\s+pip\s+install|pip3?\s+install|uv\s+install|npm\s+(?:install|add|i)\b|pnpm\s+(?:install|add)\b|yarn\s+add\b|npx\b|git\s+clone\b|gh\s+repo\s+clone\b)`)

// skillRotSoftInstructionRe matches instruction-language phrases that mark
// an install as agent-directed (mirrors agent_poisoning Pattern 2). Case-
// insensitive: these phrases do not collide with Dockerfile/CI syntax.
var skillRotSoftInstructionRe = regexp.MustCompile(`(?i)\b(?:please|you\s+(?:should|must|need\s+to|are\s+required\s+to)|make\s+sure\s+to|remember\s+to|don'?t\s+forget\s+to|before\s+(?:running|starting|deploying)|always\s+(?:run|install|use))\b`)

// skillRotRunVerbRe matches a lowercase "run"/"execute" directly prefixed
// to a fetch command. Case-SENSITIVE by design: Dockerfile "RUN pip
// install" and YAML "run: pip install" (GitHub Actions) must NOT
// escalate, while prose "run pip install foo" does.
var skillRotRunVerbRe = regexp.MustCompile(`(?:^|[^A-Za-z])(?:run|execute)\s+(?:uv\s+pip|pip3?|uv|npm|pnpm|yarn|npx|git\s+clone|gh\s+repo\s+clone)\b`)

// skillRotNameRe validates extracted package/dependency names.
var skillRotNameRe = regexp.MustCompile(`^@?[a-zA-Z0-9][a-zA-Z0-9@/._-]*$`)

// skillRotGitRefRe validates extracted git-clone references (URLs, scp-like
// remotes, owner/repo specs). Must be applied in addition to requiring "/".
var skillRotGitRefRe = regexp.MustCompile(`^[A-Za-z0-9@._~:/-]+$`)

// skillRotExcludedTokens are subcommand/flag/command tokens that must never
// be treated as a package name in the reference position.
var skillRotExcludedTokens = map[string]bool{
	"add": true, "install": true, "i": true, "test": true, "build": true,
	"update": true, "versions": true, "npm": true, "pip": true, "pip3": true,
	"pnpm": true, "yarn": true, "uvx": true, "npx": true, "uv": true,
	"node": true, "pipenv": true, "clone": true, "repo": true, "gh": true, "git": true,
}

// skillRotValueFlags are flags that consume the following token (the token
// after them is a value, not a package name).
var skillRotValueFlags = map[string]bool{
	// pip / uv
	"-r": true, "--requirement": true, "-c": true, "--constraint": true,
	"-t": true, "--target": true, "-i": true, "--index-url": true,
	"--extra-index-url": true, "--prefix": true, "--src": true,
	"--root": true, "-e": true, "--editable": true, "--trusted-host": true,
	// npm / pnpm / yarn
	"--registry": true, "--cwd": true,
	// git / gh
	"-b": true, "--branch": true, "-o": true, "--origin": true,
	"--depth": true, "--separate-git-dir": true, "--template": true,
}

// skillRotBranchFlags indicate a git/gh clone pinned to a branch or tag.
var skillRotBranchFlags = map[string]bool{"-b": true, "--branch": true}

// skillRotStripTrailing is trailing punctuation stripped from candidate
// tokens found in prose (never strips version-constraint characters).
const skillRotStripTrailing = ",.;:!?)]}'\""

// IsSkillRotInstructionPath reports whether the path names an AI-agent
// instruction file whose install commands are resolved by an agent at run
// time: SKILL.md, CLAUDE.md, AGENTS.md, .cursorrules, and .codex/config.toml.
func IsSkillRotInstructionPath(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	base := p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		base = p[i+1:]
	}
	switch base {
	case "skill.md", "claude.md", "agents.md", ".cursorrules":
		return true
	case "config.toml":
		return strings.Contains(p, ".codex/config.toml")
	}
	return false
}

// DetectSkillRot scans content for unpinned dependency references without
// filename context. Unpinned references fire Low; references on lines with
// instruction language fire Medium (the content-only heuristic from
// agent_poisoning Pattern 2).
func DetectSkillRot(content string) []Match {
	if content == "" {
		return nil
	}
	refs := skillRotExtract(content)
	mcp := skillRotMCPMatches(content)
	if len(refs) == 0 && len(mcp) == 0 {
		return nil
	}
	matches := make([]Match, 0, len(refs))
	for _, r := range refs {
		matches = append(matches, Match{
			Category:   SkillRotUnpinnedRule,
			Severity:   SeverityLow,
			Confidence: 0.8,
			Value:      truncateMatchValue(r.value),
			Index:      r.index,
			End:        r.end,
		})
		// Content-only escalation: instruction language on the same line.
		if skillRotSoftInstructionRe.MatchString(r.line) || skillRotRunVerbRe.MatchString(r.line) {
			m := matches[len(matches)-1]
			m.Category = SkillRotInstructionUnpinnedRule
			m.Severity = SeverityMedium
			matches[len(matches)-1] = m
		}
	}
	// MCP server config-block references (distinct rule ids so Pass-4
	// delta analysis can separate them; Low in non-instruction content).
	matches = append(matches, mcp...)
	return matches
}

// DetectSkillRotInFile scans content for unpinned dependency references
// with filename context. If the path is an agent-instruction file (see
// IsSkillRotInstructionPath), every unpinned reference escalates to Medium:
// an agent will resolve the registry name at execution time.
func DetectSkillRotInFile(path, content string) []Match {
	if content == "" {
		return nil
	}
	matches := DetectSkillRot(content)
	if !IsSkillRotInstructionPath(path) {
		return matches
	}
	for i := range matches {
		// Each rule family escalates to its own instruction variant so
		// Pass-4 delta analysis can tell them apart.
		switch matches[i].Category {
		case SkillRotUnpinnedRule:
			matches[i].Category = SkillRotInstructionUnpinnedRule
		case SkillRotMCPServerUnpinnedRule:
			matches[i].Category = SkillRotMCPServerInstructionUnpinnedRule
		}
		matches[i].Severity = SeverityMedium
	}
	return matches
}

// skillRotRef is one extracted, unpinned dependency reference.
type skillRotRef struct {
	value string // command phrase through the reference token
	line  string // the line containing the reference
	index int
	end   int
}

// skillRotExtract finds all unpinned dependency references in content.
// This is pure static analysis: no network, no registry lookups.
func skillRotExtract(content string) []skillRotRef {
	var refs []skillRotRef

	for _, loc := range skillRotCommandRe.FindAllStringIndex(content, -1) {
		cmdStart, cmdEnd := loc[0], loc[1]
		cmd := content[cmdStart:cmdEnd]

		// Bound the rest of the command to the current line.
		lineStart := 0
		if i := strings.LastIndexByte(content[:cmdStart], '\n'); i >= 0 {
			lineStart = i + 1
		}
		lineEnd := len(content)
		if i := strings.IndexByte(content[cmdEnd:], '\n'); i >= 0 {
			lineEnd = cmdEnd + i
		}
		rest := content[cmdEnd:lineEnd]

		ref, ok := skillRotParseRef(cmd, cmdStart, cmdEnd, rest)
		if !ok {
			continue
		}
		ref.line = content[lineStart:lineEnd]
		refs = append(refs, ref)
	}
	return refs
}

// skillRotParseRef parses the reference token following a fetch command.
// rest is the remainder of the line after the command keyword; off is the
// byte offset of rest within content.
func skillRotParseRef(cmd string, cmdStart, cmdEnd int, rest string) (skillRotRef, bool) {
	isGit := strings.Contains(cmd, "clone")

	fields := strings.Fields(rest)
	// A clone pinned to an explicit branch/tag (--branch vX) anywhere in
	// the command line is pinned, regardless of argument order.
	pinned := false
	if isGit {
		for i, tok := range fields {
			if skillRotBranchFlags[skillRotFlagKey(tok)] && i+1 < len(fields) {
				pinned = true
				break
			}
		}
	}
	if pinned {
		return skillRotRef{}, false
	}
	if strings.Contains(rest, "?ref=") {
		return skillRotRef{}, false
	}

	afterValueFlag := false
	for i, tok := range fields {
		// A token containing shell separators ends the command.
		if strings.ContainsAny(tok, "&|;`><") || strings.HasPrefix(tok, "#") {
			break
		}
		if afterValueFlag {
			afterValueFlag = false
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if skillRotValueFlags[skillRotFlagKey(tok)] {
				afterValueFlag = true
			}
			continue
		}

		tok = skillRotCleanToken(tok)
		if tok == "" {
			continue
		}
		if skillRotValidRef(isGit, tok) {
			// Space-separated version constraints (pip: "foo >= 1.0")
			// also pin the reference — check the first char of the next field.
			if i+1 < len(fields) && !isGit &&
				strings.ContainsAny(fields[i+1][:1], "=<>~![") {
				return skillRotRef{}, false
			}
			return skillRotRef{
				value: cmd + rest[:skillRotTokenOffset(rest, tok)+len(tok)],
				index: cmdStart,
				end:   cmdEnd + skillRotTokenOffset(rest, tok),
			}, true
		}
		return skillRotRef{}, false
	}
	return skillRotRef{}, false
}

// skillRotFlagKey strips "=" arguments from a flag token ("-b=v" → "-b").
func skillRotFlagKey(tok string) string {
	if i := strings.Index(tok, "="); i > 0 {
		return tok[:i]
	}
	return tok
}

// skillRotCleanToken strips wrapping quotes and trailing prose punctuation.
func skillRotCleanToken(tok string) string {
	tok = strings.Trim(tok, "'\"")
	tok = strings.TrimRight(tok, skillRotStripTrailing)
	tok = strings.Trim(tok, "'\"")
	return tok
}

// skillRotValidRef applies the pinning and noise-discipline rules to a
// candidate reference token.
func skillRotValidRef(isGit bool, tok string) bool {
	// Template variables and placeholders are never findings.
	if strings.HasPrefix(tok, "$") || strings.HasPrefix(tok, "<") ||
		strings.HasPrefix(tok, "{") || strings.HasPrefix(tok, ".") ||
		strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "~") ||
		strings.Contains(tok, "{{") {
		return false
	}

	if isGit {
		// Pinned clone: explicit commit/tag fragment or branch flag.
		if strings.Contains(tok, "#") || strings.Contains(tok, "?ref=") {
			return false
		}
		// A clone target must name a location: URL, scp-like remote, or
		// owner/repo spec. Relative paths and bare names are excluded.
		if !strings.Contains(tok, "/") || !skillRotGitRefRe.MatchString(tok) {
			return false
		}
		// Bare "://" URLs are valid clone targets (unlike package position).
		return len(tok) > 2
	}

	// Package position: bare URLs are excluded.
	if strings.Contains(tok, "://") {
		return false
	}
	// Pinned: version constraint, range, or @version (incl. @latest).
	// LastIndex, not Index: a scoped package (@scope/pkg@latest) carries an
	// @ at position 0 (the scope sigil), and the pin check must look at the
	// LAST @ — otherwise @scope/pkg@latest misfires as unpinned (2026-12-18
	// random-50 adjudication: 3/50 FPs, all the npx --package @x@latest form).
	if strings.ContainsAny(tok, "=<>~^[") {
		return false
	}
	if strings.LastIndex(tok, "@") > 0 { // "@version"; "@scope/pkg" keeps its only @ at 0
		return false
	}
	// Excluded subcommand/command tokens.
	if skillRotExcludedTokens[strings.ToLower(tok)] {
		return false
	}
	// Name grammar and minimum length.
	if len(tok) <= 2 || !skillRotNameRe.MatchString(tok) {
		return false
	}
	return true
}

// truncateMatchValue caps a match value at 200 characters.
func truncateMatchValue(v string) string {
	if len(v) > 200 {
		return v[:200] + "..."
	}
	return v
}

// skillRotTokenOffset returns the byte offset of tok within rest, or -1.
func skillRotTokenOffset(rest, tok string) int {
	fields := strings.Fields(rest)
	off := 0
	for _, f := range fields {
		fStart := strings.Index(rest[off:], f) + off
		fEnd := fStart + len(f)
		clean := skillRotCleanToken(f)
		if clean == tok {
			return fStart
		}
		off = fEnd
	}
	return -1
}
