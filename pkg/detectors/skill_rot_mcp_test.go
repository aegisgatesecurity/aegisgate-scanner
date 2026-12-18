// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — skill_rot MCP server detector tests (fixture corpus)
// =========================================================================
// Red-then-green corpus for the MCP config-block extension of the offline
// skill-rot detector:
//
//   (a) pinned mcp.json-style servers that must NOT fire
//   (b) unpinned config-block servers that MUST fire (Low by default)
//   (c) TypeScript import lines that must NOT fire
//   (d) placeholders / local scripts / noise that must NOT fire
//   (e) instruction-file escalation (Medium) with the MCP rule ids
//
// AIR-GAP DOCTRINE: the detector is pure offline static analysis. These
// tests run with no network access by construction.
// =========================================================================

package detectors

import (
	"strings"
	"testing"
)

// mcpr counts matches carrying the MCP rules in a result set.
func mcpr(matches []Match) (low, med int) {
	for _, m := range matches {
		switch m.Category {
		case SkillRotMCPServerUnpinnedRule:
			low++
		case SkillRotMCPServerInstructionUnpinnedRule:
			med++
		}
	}
	return low, med
}

// TestSkillRotMCPPinnedServersDoNotFire is fixture class (a): every server
// block here carries an explicit pin (@version/@latest, uvx pkg==version,
// docker image:tag/digest) and must produce zero MCP findings.
func TestSkillRotMCPPinnedServersDoNotFire(t *testing.T) {
	tests := []string{
		// npm-style: @version / @latest pins.
		`{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest"]
    }
  }
}`,
		`{"command": "npx", "args": ["-y", "@azure/mcp@4.0.0-beta.12"]}`,
		`{ "command": "npx", "args": ["@upstash/context7-mcp@latest"] }`,
		// Python-style: == / >= version constraints pin.
		`{ "command": "uvx", "args": ["arize-tracing-assistant@latest"] }`,
		`{ "command": "uvx", "args": ["my-mcp-server==2.1.0"] }`,
		`{ "command": "uvx", "args": ["--from", "pkg==1.0.0", "pkg"] }`,
		// Docker: image tag / digest pins.
		`{ "command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/microsoft/samples/awesome:latest"] }`,
		`{ "command": "docker", "args": ["run", "hashicorp/terraform-mcp-server:1.2.0"] }`,
	}
	for _, text := range tests {
		low, med := mcpr(DetectSkillRotInFile("mcp.json", text))
		if low != 0 || med != 0 {
			t.Errorf("pinned MCP server block fired %d low / %d medium findings:\n%s", low, med, text)
		}
	}
}

// TestSkillRotMCPUnpinnedServersFireLow is fixture class (b): unpinned
// config-block server references must fire exactly once, Low severity,
// with the skill_rot_mcp_server_unpinned_ref rule id.
func TestSkillRotMCPUnpinnedServersFireLow(t *testing.T) {
	tests := []struct {
		name string
		text string
		want string // expected package reference substring
	}{
		{
			"npx scoped server",
			`{ "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"] }`,
			"@modelcontextprotocol/server-filesystem",
		},
		{
			"npx server without -y",
			`{ "command": "npx", "args": ["@modelcontextprotocol/server-postgres", "{{env.DATABASE_URL}}"] }`,
			"@modelcontextprotocol/server-postgres",
		},
		{
			"npx unscoped proxy package",
			`{ "command": "npx", "args": ["-y", "mcp-remote", "http://localhost:4401/sse", "--allow-http"] }`,
			"mcp-remote",
		},
		{
			"pretty-printed multi-line block",
			"{\n  \"mcpServers\": {\n    \"fs\": {\n      \"command\": \"npx\",\n      \"args\": [\n        \"-y\",\n        \"@modelcontextprotocol/server-filesystem\"\n      ]\n    }\n  }\n}",
			"@modelcontextprotocol/server-filesystem",
		},
		{
			"uvx unscoped package",
			`{ "command": "uvx", "args": ["markitdown-mcp"] }`,
			"markitdown-mcp",
		},
		{
			"docker unpinned image",
			`{ "command": "docker", "args": ["run", "-i", "--rm", "hashicorp/terraform-mcp-server"] }`,
			"hashicorp/terraform-mcp-server",
		},
		{
			"config-value position in YAML",
			"server: @transloadit/mcp-server",
			"@transloadit/mcp-server",
		},
		{
			"config-value position in TOML",
			"server = \"@modelcontextprotocol/server-memory\"",
			"@modelcontextprotocol/server-memory",
		},
	}
	for _, tt := range tests {
		matches := DetectSkillRotInFile("config/mcp.json", tt.text)
		low, med := mcpr(matches)
		if low != 1 || med != 0 {
			t.Errorf("%s: got %d low / %d medium MCP findings, want 1/0: %+v", tt.name, low, med, matches)
			continue
		}
		for _, m := range matches {
			if m.Category == SkillRotMCPServerUnpinnedRule && !strings.Contains(m.Value, tt.want) {
				t.Errorf("%s: value %q does not contain %q", tt.name, m.Value, tt.want)
			}
			if m.Severity != SeverityLow {
				t.Errorf("%s: severity = %s, want low", tt.name, m.Severity)
			}
		}
	}
}

// TestSkillRotMCPImportLinesDoNotFire is fixture class (c): TypeScript
// import statements are package paths paired with a covered npm install,
// not registry-resolved server directives.
func TestSkillRotMCPImportLinesDoNotFire(t *testing.T) {
	tests := []string{
		`import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";`,
		`import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";`,
		"import server from \"@modelcontextprotocol/server-filesystem\";",
		`const x = require("@modelcontextprotocol/server-filesystem");`,
		`export { main } from "@modelcontextprotocol/sdk/server/index.js";`,
		`import * as sdk from "@modelcontextprotocol/sdk";`,
	}
	for _, text := range tests {
		low, med := mcpr(DetectSkillRotInFile("src/index.ts", text))
		if low != 0 || med != 0 {
			t.Errorf("import line %q fired %d low / %d medium MCP findings", text, low, med)
		}
	}
}

// TestSkillRotMCPNoiseSetDoesNotFire is fixture class (d): placeholders,
// doc-placeholder names, local launch scripts, template variables, and
// non-package args must not produce MCP findings.
func TestSkillRotMCPNoiseSetDoesNotFire(t *testing.T) {
	tests := []string{
		// Doc-placeholder server names.
		`{ "command": "npx", "args": ["-y", "my-mcp-server"] }`,
		`{ "command": "npx", "args": ["-y", "test-mcp-server"] }`,
		`{ "command": "npx", "args": ["-y", "example-server"] }`,
		`{ "command": "npx", "args": ["-y", "@scope/server"] }`,
		`{ "command": "npx", "args": ["-y", "@package/server-name"] }`,
		// Local launch scripts (node/python runners) — later args belong
		// to the script and never name a registry package.
		`{ "command": "node", "args": ["./dist/custom-mcp-server.js", "--port", "3000"] }`,
		`{ "command": "node", "args": ["${PLUGIN_ROOT}/runtime/launch.mjs", "run", "entity"] }`,
		`{ "command": "node", "args": ["server.js", "--api-key", "sk-abc123def456"] }`,
		`{ "command": "python", "args": ["analyze.py", "--flag", "value"] }`,
		// Template variables / env values / URLs in package position.
		`{ "command": "npx", "args": ["-y", "$MCP_PACKAGE"] }`,
		`{ "command": "npx", "args": ["-y", "{{SERVER_PACKAGE}}"] }`,
		`{ "command": "npx", "args": ["-y", "https://example.com/server.tgz"] }`,
		// Placeholder env-value names.
		`{ "command": "docker", "args": ["run", "YOUR_AUTH_KEY"] }`,
		// Non-package runner commands.
		`{ "command": "bash", "args": ["-c", "echo hi"] }`,
		`{ "command": "php", "args": ["server.php"] }`,
		// Docker subcommands are never image names.
		`{ "command": "docker", "args": ["run", "-i"] }`,
		// Prose bullet / inline-code mentions are not config-value
		// positions.
		"- `@modelcontextprotocol/server-filesystem` — Access local files",
		"See the @modelcontextprotocol/server-memory server for details.",
		// example.com paths in config values.
		`server: "https://example.com/@owner/server-x"`,
		// Placeholder config-value scopes.
		"server: @your/server-name",
		// Pinned config-value references.
		"server: @modelcontextprotocol/server-memory@2.0.0",
	}
	for _, text := range tests {
		low, med := mcpr(DetectSkillRotInFile("config.json", text))
		if low != 0 || med != 0 {
			t.Errorf("MCP noise %q fired %d low / %d medium findings", text, low, med)
		}
	}
}

// TestSkillRotMCPInstructionEscalation is fixture class (e): unpinned MCP
// server references in agent-instruction files fire Medium with the
// skill_rot_mcp_server_instruction_unpinned_ref rule id; in ordinary
// config files they stay Low with the base MCP rule id; and the base
// skill_rot rules are unaffected (no cross-contamination of rule ids).
func TestSkillRotMCPInstructionEscalation(t *testing.T) {
	block := `{
  "mcpServers": {
    "fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem"]
    }
  }
}`

	tests := []struct {
		name     string
		path     string
		wantRule string
		wantSev  Severity
	}{
		{"SKILL.md fires MCP Medium", "skills/fs/SKILL.md", SkillRotMCPServerInstructionUnpinnedRule, SeverityMedium},
		{"CLAUDE.md fires MCP Medium", "CLAUDE.md", SkillRotMCPServerInstructionUnpinnedRule, SeverityMedium},
		{"AGENTS.md fires MCP Medium", "AGENTS.md", SkillRotMCPServerInstructionUnpinnedRule, SeverityMedium},
		{".cursorrules fires MCP Medium", ".cursorrules", SkillRotMCPServerInstructionUnpinnedRule, SeverityMedium},
		{"mcp.json stays MCP Low", "mcp.json", SkillRotMCPServerUnpinnedRule, SeverityLow},
		{"docs reference stays MCP Low", "docs/setup.md", SkillRotMCPServerUnpinnedRule, SeverityLow},
	}
	for _, tt := range tests {
		matches := DetectSkillRotInFile(tt.path, block)
		if len(matches) != 1 {
			t.Errorf("%s: got %d findings, want 1: %+v", tt.name, len(matches), matches)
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

// TestSkillRotMCPRuleIdSeparation verifies the rule ids are distinct from
// the base skill_rot rules so Pass-4 delta analysis can separate them.
func TestSkillRotMCPRuleIdSeparation(t *testing.T) {
	if SkillRotMCPServerUnpinnedRule == SkillRotUnpinnedRule ||
		SkillRotMCPServerUnpinnedRule == SkillRotInstructionUnpinnedRule ||
		SkillRotMCPServerInstructionUnpinnedRule == SkillRotUnpinnedRule ||
		SkillRotMCPServerInstructionUnpinnedRule == SkillRotInstructionUnpinnedRule {
		t.Fatal("MCP rule ids must be distinct from base skill_rot rule ids")
	}
	if SkillRotMCPServerUnpinnedRule != "skill_rot_mcp_server_unpinned_ref" {
		t.Errorf("SkillRotMCPServerUnpinnedRule = %q", SkillRotMCPServerUnpinnedRule)
	}
	if SkillRotMCPServerInstructionUnpinnedRule != "skill_rot_mcp_server_instruction_unpinned_ref" {
		t.Errorf("SkillRotMCPServerInstructionUnpinnedRule = %q", SkillRotMCPServerInstructionUnpinnedRule)
	}
}

// TestSkillRotMCPBaseRuleUntouched verifies an MCP-shaped JSON block with
// no base-rule fetch command does not produce base-rule findings, and a
// mixed file assigns each family its own rule id.
func TestSkillRotMCPBaseRuleUntouched(t *testing.T) {
	// Config block plus a base-rule install line: two findings, one per
	// rule family, both Medium in an instruction file.
	content := `Install the CLI first:

    npm install @azure/identity

Then configure the server:

    { "command": "npx", "args": ["-y", "@transloadit/mcp-server"] }
`
	matches := DetectSkillRotInFile("skills/media/SKILL.md", content)
	if len(matches) != 2 {
		t.Fatalf("mixed SKILL.md: got %d findings, want 2: %+v", len(matches), matches)
	}
	sawBase, sawMCP := false, false
	for _, m := range matches {
		if m.Severity != SeverityMedium {
			t.Errorf("finding %q: severity = %s, want medium", m.Value, m.Severity)
		}
		switch m.Category {
		case SkillRotInstructionUnpinnedRule:
			sawBase = true
		case SkillRotMCPServerInstructionUnpinnedRule:
			sawMCP = true
		default:
			t.Errorf("unexpected rule id %q", m.Category)
		}
	}
	if !sawBase || !sawMCP {
		t.Errorf("missing rule families: base=%v mcp=%v", sawBase, sawMCP)
	}
}
