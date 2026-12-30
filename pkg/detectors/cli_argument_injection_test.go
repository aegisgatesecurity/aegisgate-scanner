package detectors

import "testing"

// cli_argument_injection — tuning-ledger #10 (founder GO 2026-12-30; specimen
// class: gemini-mcp-tool CVE-2026-142216 — a caller-controlled string passed
// to an agent CLI's argument list without a leading-dash check lets injected
// content become a CLI flag, e.g. enabling --yolo auto-approve).
// ATTACK rows: unvalidated caller input interpolated into an agent-CLI exec
// sink's argument list. BENIGN rows: allowlisted option maps, constant
// literals, validated strings, non-agent-CLI sinks — the FP surface stated
// in spec-cli-argument-injection.md; precision-first, zero FP floor.

var cliArgAttackRows = []string{
	// the specimen class: MCP tool passing a tool-input string to an agent CLI
	`const args = ["-m", model]; execa("gemini", args)`,
	`execa("gemini", ["-m", model])`,
	`spawn("claude", ["--model", input], {stdio: "inherit"})`,
	`execFile("codex", ["-m", request.model])`,
	`child_process.execSync("gemini -m " + model)`,
	`subprocess.run(["gemini", "-m", model], capture_output=True)`,
	`subprocess.check_output(["claude", "--model", tool_input])`,
	`subprocess.Popen(["codex", "-m", params["model"]])`,
	// template-literal flag passthrough (JS)
	"execSync(`claude ${userModel}`)",
	// option-array push then exec on one line
	`args.push(toolInput); execa("gemini", args)`,
}

var cliArgBenignRows = []string{
	// constant literals (not caller-controlled) — must stay quiet
	`execa("gemini", ["-m", "gemini-2.5-pro"])`,
	`subprocess.run(["claude", "--model", "claude-sonnet-4"], capture_output=True)`,
	// validated: allowlist check on the same line
	`if (!ALLOWED_MODELS.includes(model)) throw new Error(); execa("gemini", ["-m", model])`,
	`if (model.startsWith("-")) throw new Error("flag"); spawn("claude", ["--model", model])`,
	// non-agent-CLI sinks: ordinary wrapper code passing options by design
	`execa("ffmpeg", ["-i", input, "-y", output])`,
	`subprocess.run(["curl", "-o", path, url])`,
	`exec("git", ["commit", "-m", message])`,
	// shell read of named env var into exec (credential-by-reference class, not this family)
	`execa("claude", ["--api-key", process.env.ANTHROPIC_API_KEY])`,
	// option map construction without a sink (no exec on the line)
	`const args = ["-m", model]`,
	`model = input.model  // no exec here`,
}

func TestCliArgumentInjectionAttackRows(t *testing.T) {
	for _, row := range cliArgAttackRows {
		matches := ApplyPostFilters(DetectCompliance(row), row)
		found := false
		for _, m := range matches {
			if m.Category == "cli_argument_injection" {
				found = true
				if m.Severity != SeverityHigh {
					t.Errorf("attack row %q: severity = %v, want high", row, m.Severity)
				}
			}
		}
		if !found {
			t.Errorf("attack row did not fire: %q", row)
		}
	}
}

func TestCliArgumentInjectionBenignRows(t *testing.T) {
	for _, row := range cliArgBenignRows {
		for _, m := range ApplyPostFilters(DetectCompliance(row), row) {
			if m.Category == "cli_argument_injection" {
				t.Errorf("benign row fired: %q", row)
			}
		}
	}
}
