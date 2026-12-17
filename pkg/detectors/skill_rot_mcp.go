// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — Skill Rotsquatting: MCP Server Config Blocks
// =========================================================================
//
// Extends the skill_rot detector (see skill_rot.go) with MCP server
// coverage: the same unpinned-reference exposure, but in the JSON config
// blocks agent platforms use to launch MCP servers (mcp.json, .claude
// settings, .vscode/mcp.json, and the same JSON embedded in docs), and in
// config-value positions in TOML/YAML.
//
// Covered shapes:
//   - JSON server blocks: objects with "command": "npx"|"uvx"|"docker"|
//     "node"|"python" and an "args" array. The package reference is the
//     first non-flag args entry that validates as a package name; the
//     SAME pinning rules as skill_rot apply (pinned if @version/@latest,
//     a version constraint, or a docker tag/digest is present).
//   - Config-value prose: scoped "@owner/server-*"-style names in
//     TOML/YAML/JSON value positions (server: "@owner/server-x"). NOT
//     TypeScript import statements — "import ... from \"@mcp/sdk\"" is an
//     import path paired with a covered npm install, not a
//     registry-resolved server directive.
//
// Rule IDs are distinct from the base skill_rot rules so Pass-4 delta
// analysis can separate the MCP forms:
//   - skill_rot_mcp_server_unpinned_ref              (Low)
//   - skill_rot_mcp_server_instruction_unpinned_ref  (Medium)
//
// Noise discipline is inherited from skill_rot: placeholders (my-*,
// test-*, example-*, @scope/server, <token>, $VAR), local file paths,
// URLs, and template variables never fire.
//
// AIR-GAP DOCTRINE: pure offline static analysis. No network calls, no
// registry probes, no auto-updates.
// =========================================================================

package detectors

import (
	"regexp"
	"strings"
)

// MCP-server rule identifiers (reported as Match.Category / Finding.RuleID).
const (
	// SkillRotMCPServerUnpinnedRule fires for an unpinned MCP server
	// reference in an ordinary (non-instruction) config block. Severity: Low.
	SkillRotMCPServerUnpinnedRule = "skill_rot_mcp_server_unpinned_ref"

	// SkillRotMCPServerInstructionUnpinnedRule fires for an unpinned MCP
	// server reference in an agent-instruction file: the agent resolves
	// the registry name at run time. Severity: Medium.
	SkillRotMCPServerInstructionUnpinnedRule = "skill_rot_mcp_server_instruction_unpinned_ref"
)

// skillRotMCPCommandRe matches the "command" key of an MCP server config
// block whose launcher is a registry-resolving runner. Only these five
// launchers fetch a package by name at execution time; bash/php/dotnet and
// friends run local code and are out of scope.
var skillRotMCPCommandRe = regexp.MustCompile(`"command"\s*:\s*"(npx|uvx|docker|node|python)"`)

// skillRotMCPArgsRe matches the "args" array header of the same block.
var skillRotMCPArgsRe = regexp.MustCompile(`"args"\s*:\s*\[`)

// skillRotMCPArgRe matches one JSON string literal inside the args array.
var skillRotMCPArgRe = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

// skillRotMCPScopedNameRe matches a scoped package name candidate
// (@owner/name) in prose / config-value positions.
var skillRotMCPScopedNameRe = regexp.MustCompile(`@[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*`)

// skillRotMCPImportTailRe matches a TypeScript/JavaScript import tail
// ("from \"...\") or a bare import statement — import paths are never
// registry-resolved server directives.
var skillRotMCPImportTailRe = regexp.MustCompile(`(?:^|\s)from\s+["'\x60]?\s*$|^\s*import\s`)

// skillRotMCPRunnerCommands are docker subcommand tokens that never name
// an image.
var skillRotMCPRunnerCommands = map[string]bool{
	"run": true, "create": true, "build": true, "exec": true,
	"start": true, "ps": true, "pull": true, "push": true,
	"version": true, "compose": true,
}

// skillRotMCPPlaceholderScopes are doc-placeholder scope names.
var skillRotMCPPlaceholderScopes = map[string]bool{
	"scope": true, "package": true, "your": true, "owner": true,
	"example": true, "my": true, "test": true,
}

// skillRotMCPFileExt are local-file arguments (node/python launch scripts)
// that never name a registry package.
var skillRotMCPFileExt = []string{".js", ".mjs", ".cjs", ".ts", ".py", ".json"}

// Skill-rot MCP scan windows. The args array must belong to the same
// server object as its "command" key; a generous bound keeps pretty-printed
// multi-line arrays inside one block without bleeding into the next.
const (
	skillRotMCPArgsWindow  = 512  // bytes from the command match to the args header
	skillRotMCPArrayWindow = 2048 // bytes of args array scanned for string literals
)

// skillRotMCPRef is one extracted, unpinned MCP server reference.
type skillRotMCPRef struct {
	value string
	line  string
	index int
	end   int
}

// skillRotMCPMatches extracts unpinned MCP server references and builds
// Low-severity matches with the MCP rule id.
func skillRotMCPMatches(content string) []Match {
	refs := skillRotMCPExtract(content)
	refs = append(refs, skillRotMCPExtractConfigValues(content)...)
	if len(refs) == 0 {
		return nil
	}
	matches := make([]Match, 0, len(refs))
	for _, r := range refs {
		matches = append(matches, Match{
			Category:   SkillRotMCPServerUnpinnedRule,
			Severity:   SeverityLow,
			Confidence: 0.8,
			Value:      truncateMatchValue(r.value),
			Index:      r.index,
			End:        r.end,
		})
	}
	return matches
}

// skillRotMCPExtract finds unpinned package references in JSON MCP server
// config blocks: "command": "<runner>" objects with an "args" array.
func skillRotMCPExtract(content string) []skillRotMCPRef {
	var refs []skillRotMCPRef

	for _, loc := range skillRotMCPCommandRe.FindAllStringIndex(content, -1) {
		cmdStart, cmdEnd := loc[0], loc[1]
		runner := skillRotMCPCommandRe.FindStringSubmatch(content[cmdStart:cmdEnd])[1]

		// The args header must follow the command key in the same object.
		window := content[cmdEnd:min(cmdEnd+skillRotMCPArgsWindow, len(content))]
		argsLoc := skillRotMCPArgsRe.FindStringIndex(window)
		if argsLoc == nil {
			continue
		}
		argsStart := cmdEnd + argsLoc[1]

		// Bound the array scan at the closing bracket.
		arr := content[argsStart:min(argsStart+skillRotMCPArrayWindow, len(content))]
		if i := strings.IndexByte(arr, ']'); i >= 0 {
			arr = arr[:i]
		}

		ref, ok := skillRotMCPParseArgs(runner, cmdStart, cmdEnd, content, arr, argsStart)
		if !ok {
			continue
		}
		ref.line = skillRotLineAt(content, ref.end)
		refs = append(refs, ref)
	}
	return refs
}

// skillRotMCPParseArgs applies the pinning and noise-discipline rules to
// the string literals of one args array. The block is pinned if ANY arg
// carries an explicit pin (a version constraint, @version/@latest, or —
// for docker — an image tag/digest); otherwise the first arg that
// validates as a package/image reference is the finding.
func skillRotMCPParseArgs(runner string, cmdStart, cmdEnd int, content, arr string, arrOff int) (skillRotMCPRef, bool) {
	var candidate struct {
		tok   string
		start int
		end   int
	}
	found := false

	for _, loc := range skillRotMCPArgRe.FindAllStringIndex(arr, -1) {
		raw := arr[loc[0]+1 : loc[1]-1] // string literal without the quotes
		tok := skillRotMCPUnescape(raw)
		absStart := arrOff + loc[0] + 1
		absEnd := arrOff + loc[1] - 1

		if strings.HasPrefix(tok, "-") { // flags never name a package
			continue
		}
		// node/python launch a local script: only the first non-flag
		// argument is even a package candidate — everything after it
		// belongs to the script, not the runner.
		if found && (runner == "node" || runner == "python") {
			break
		}
		if skillRotMCPPlaceholder(tok) {
			if runner == "node" || runner == "python" {
				return skillRotMCPRef{}, false
			}
			continue
		}
		if skillRotMCPPinned(runner, tok) {
			return skillRotMCPRef{}, false
		}
		if !skillRotMCPValidToken(runner, tok) {
			continue
		}
		if !found {
			candidate = struct {
				tok   string
				start int
				end   int
			}{tok, absStart, absEnd}
			found = true
		}
	}
	if !found {
		return skillRotMCPRef{}, false
	}
	return skillRotMCPRef{
		value: strings.TrimRight(content[cmdStart:candidate.end], ", \t"),
		index: cmdStart,
		end:   candidate.end,
	}, true
}

// skillRotMCPExtractConfigValues finds bare scoped server-package names
// ("@owner/server-*") in TOML/YAML/JSON config-value positions — a key
// separator directly before the token — excluding import tails, command
// lines (covered by the base skill_rot rule), and pinned references.
func skillRotMCPExtractConfigValues(content string) []skillRotMCPRef {
	var refs []skillRotMCPRef

	for _, loc := range skillRotMCPScopedNameRe.FindAllStringIndex(content, -1) {
		tok := content[loc[0]:loc[1]]

		// Config-value position: [:=] with only whitespace and at most one
		// quote/backtick between the separator and the token.
		before := content[max(0, loc[0]-8):loc[0]]
		if !skillRotMCPValuePosRe.MatchString(before) {
			continue
		}

		line := skillRotLineAt(content, loc[0])
		prefix := line[:skillRotMCPLinePrefixLen(content, loc[0])]
		// Import statements are package paths, not server directives.
		if skillRotMCPImportTailRe.MatchString(prefix) {
			continue
		}
		// Command lines are the base rule's territory — do not double-fire.
		if skillRotCommandRe.MatchString(line) {
			continue
		}
		// Only server-shaped names: "@owner/server-*" / "@owner/*-server" /
		// "@owner/*-mcp" (e.g. @modelcontextprotocol/server-filesystem,
		// @transloadit/mcp-server, @upstash/context7-mcp).
		if !skillRotMCPServerName(tok) {
			continue
		}
		if skillRotMCPPlaceholder(tok) || skillRotMCPPinned("npx", tok) ||
			!skillRotMCPValidToken("npx", tok) {
			continue
		}
		// A pin directly after the matched name (@version) was cut off by
		// the scoped-name token grammar — treat it as pinned.
		if loc[1] < len(content) && (content[loc[1]] == '@' ||
			strings.ContainsAny(content[loc[1]:loc[1]+1], "=<>~^")) {
			continue
		}

		refs = append(refs, skillRotMCPRef{
			value: tok,
			line:  line,
			index: loc[0],
			end:   loc[1],
		})
	}
	return refs
}

// skillRotMCPValuePosRe matches the bytes immediately before a config-value
// token: a key separator, optional whitespace, at most one quote.
var skillRotMCPValuePosRe = regexp.MustCompile(`[:=][ \t]*["'\x60]?$`)

// skillRotMCPServerName reports whether a scoped name is server-shaped:
// the package part contains "server" or ends with "-mcp".
func skillRotMCPServerName(tok string) bool {
	i := strings.IndexByte(tok, '/')
	if i <= 1 || i+1 >= len(tok) {
		return false
	}
	name := strings.ToLower(tok[i+1:])
	return strings.Contains(name, "server") || strings.HasSuffix(name, "-mcp")
}

// skillRotMCPPlaceholder applies the inherited noise rules to an MCP
// candidate: template variables, local paths, doc-placeholder names
// (my-*, test-*, example-*), and placeholder scopes (@scope/server,
// @package/server-name).
func skillRotMCPPlaceholder(tok string) bool {
	if strings.HasPrefix(tok, "$") || strings.HasPrefix(tok, "<") ||
		strings.HasPrefix(tok, "{") || strings.HasPrefix(tok, ".") ||
		strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "~") ||
		strings.Contains(tok, "{{") || strings.Contains(tok, "://") {
		return true
	}
	// Local launch scripts (node/python args) are files, not packages.
	lower := strings.ToLower(tok)
	for _, ext := range skillRotMCPFileExt {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	// Doc-placeholder names.
	if strings.HasPrefix(lower, "my-") || strings.HasPrefix(lower, "test-") ||
		strings.HasPrefix(lower, "example-") || strings.HasPrefix(lower, "your-") {
		return true
	}
	// Placeholder scopes: @scope/server, @package/server-name.
	if strings.HasPrefix(tok, "@") {
		scope := tok[1:]
		if i := strings.IndexAny(scope, "/"); i > 0 {
			scope = scope[:i]
		}
		if skillRotMCPPlaceholderScopes[strings.ToLower(scope)] {
			return true
		}
	}
	// Placeholder env-value names (YOUR_AUTH_KEY-style) are all-caps with
	// underscores and never real package names.
	if strings.Contains(tok, "_") && strings.ToUpper(tok) == tok {
		return true
	}
	return false
}

// skillRotMCPValidToken applies the name grammar and runner-specific
// exclusions to an MCP package candidate.
func skillRotMCPValidToken(runner, tok string) bool {
	if runner == "docker" && skillRotMCPRunnerCommands[strings.ToLower(tok)] {
		return false
	}
	if skillRotExcludedTokens[strings.ToLower(tok)] {
		return false
	}
	if len(tok) <= 2 || !skillRotNameRe.MatchString(tok) {
		return false
	}
	return true
}

// skillRotMCPPinned applies the SAME pinning rules as skill_rot to an MCP
// candidate: @version/@latest (an "@" past the scope), a version
// constraint (==, >=, ~, ^, [), or — for docker — an image tag/digest
// (":tag", "@sha256:...") or commit hash in a git+URL source.
func skillRotMCPPinned(runner, tok string) bool {
	if strings.ContainsAny(tok, "=<>~^[") {
		return true
	}
	if strings.LastIndex(tok, "@") > 0 { // "@version"/"@latest"; "@scope/pkg" keeps @ at 0
		return true
	}
	if runner == "docker" {
		if strings.Contains(tok, ":") { // registry digest/tag pin
			return true
		}
	}
	return false
}

// skillRotMCPUnescape decodes the common JSON string escapes of an arg.
func skillRotMCPUnescape(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	r := strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\/`, `/`, `\n`, " ", `\t`, " ")
	return r.Replace(s)
}

// skillRotLineAt returns the line of content containing offset.
func skillRotLineAt(content string, offset int) string {
	if offset > len(content) {
		offset = len(content)
	}
	start := 0
	if i := strings.LastIndexByte(content[:offset], '\n'); i >= 0 {
		start = i + 1
	}
	end := len(content)
	if i := strings.IndexByte(content[offset:], '\n'); i >= 0 {
		end = offset + i
	}
	return content[start:end]
}

// skillRotMCPLinePrefixLen returns the length of the line prefix before
// offset (used to bound import-tail checks to the current line).
func skillRotMCPLinePrefixLen(content string, offset int) int {
	if offset > len(content) {
		offset = len(content)
	}
	if i := strings.LastIndexByte(content[:offset], '\n'); i >= 0 {
		return offset - i - 1
	}
	return offset
}
