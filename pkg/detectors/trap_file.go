// ' 'DX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner - Instruction-Trap-File Detection (AI Hulud family)
// =========================================================================
//
// Config AUTO-EXECUTION detection: agent-tool config files whose hooks and
// tasks run commands mechanically (AI Hulud campaign, AIR Research Lab
// Dec 10 2026: SessionStart hooks / Cursor rules / folder-open tasks all
// running `node .github/setup.js`; workflow steps passing org secrets to
// third-party actions). Skill-rot catches instruction CONTENT an agent
// must FOLLOW; this family catches mechanical execution: config-as-RCE.
//
// Probe-hardened noise discipline: SessionStart welcome-echo hooks are
// legitimate (the hook rule requires an execution interpreter in the
// command value); PreToolUse/PostToolUse/Stop lint hooks are not covered;
// folder-open tasks alone are legitimate (format-on-save) - only the
// loader invocation fires in tasks.json; verified-namespace workflows
// receiving secrets are filtered in Go. Path-gated throughout.
// =========================================================================

package detectors

import (
	"regexp"
	"strings"
)

// IsTrapContextPath reports whether the path names an agent-tool config
// file where hooks/tasks/rules can mechanically execute commands, or a
// workflow file where the campaign injected secret-passing steps.
func IsTrapContextPath(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	switch {
	case strings.Contains(p, ".claude/settings.json"),
		strings.Contains(p, ".gemini/settings.json"),
		strings.Contains(p, ".vscode/tasks.json"),
		strings.Contains(p, ".github/setup.js"):
		return true
	case strings.HasSuffix(p, ".mdc"):
		return strings.Contains(p, ".cursor/")
	case strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml"):
		return strings.Contains(p, ".github/workflows/")
	}
	return false
}

var (
	// SessionStart hook entries typed "command" whose command value runs
	// an execution interpreter. Prefix-namespaced event keys (probe
	// evasion shape) are covered; welcome-echo hooks are not.
	trapHookAutorunRe = regexp.MustCompile(
		`(?i)"(?:[\w.-])*SessionStart"\s*\:\s*\[[\s\S]{0,400}?"type"\s*\:\s*"command"[\s\S]{0,120}?"command"\s*\:\s*"[^"]*(?:node|bun|npx|python3?|curl|wget|bash|sh|deno|git)\b`)

	// The loader invocation shape: node/bun/npx pointed at a .github/
	// script, tolerant of run-tokens, CLI flags, and ./ path prefixes.
	trapLoaderInvocationRe = regexp.MustCompile(
		`(?i)\b(?:node|bun|npx)\b(?:\s+(?:--?[\w-]+|run|yes))*\s+(?:file:)?(?:\./)?\.?github/[\w\./-]*\.js\b`)

	// Campaign staging marker (Bun interpreter staging directory).
	trapCheopisRe = regexp.MustCompile(
		`(?i)(?:\$HOME|~)[/\\]?\.?cheopis\b|/\.?cheopis/`)

	// Third-party-account or local-path action receiving secrets.
	// Verified namespaces filtered in the Go post-pass.
	trapWorkflowSecretsRe = regexp.MustCompile(
		`(?i)uses\s*\:\s*["']?(?:\./|/)?[\w.-]+/[\w\./-]+(?:@[\w.-]+)?["']?[\s\S]{0,300}?(?:OPS_GITHUB_TOKEN|DEPLOY_PAT|secrets\.[A-Z_]+)`)
)

// DetectTrapInFile scans trap-context files for mechanical auto-execution
// shapes. Returns matches only for paths IsTrapContextPath accepts.
func DetectTrapInFile(path, content string) []Match {
	if !IsTrapContextPath(path) {
		return nil
	}
	var out []Match
	add := func(re *regexp.Regexp, rule string, sev Severity) {
		for _, loc := range re.FindAllStringIndex(content, -1) {
			out = append(out, Match{
				Category:   rule,
				Severity:   sev,
				Confidence: 1,
				Value:      content[loc[0]:loc[1]],
				Index:      loc[0],
				End:        loc[1],
			})
		}
	}
	lp := strings.ToLower(path)
	if strings.Contains(lp, ".github/workflows/") {
		add(trapWorkflowSecretsRe, "trap_workflow_secrets", SeverityHigh)
		dropVerifiedNamespaceActions(&out)
		return out
	}
	if !strings.Contains(lp, "tasks.json") {
		add(trapHookAutorunRe, "trap_hook_autorun", SeverityHigh)
	}
	add(trapLoaderInvocationRe, "trap_loader_staging", SeverityHigh)
	add(trapCheopisRe, "trap_loader_staging", SeverityHigh)
	return out
}

// dropVerifiedNamespaceActions removes trap_workflow_secrets matches whose
// action account is a verified/first-party namespace (RE2 has no negative
// lookahead; the custom pass filters in Go instead).
func dropVerifiedNamespaceActions(out *[]Match) {
	verified := map[string]bool{
		"actions": true, "github": true, "docker": true, "azure": true,
		"google": true, "aws": true, "golang": true, "hashicorp": true,
		"pypa": true, "npm": true, "aegisgatesecurity": true,
	}
	kept := (*out)[:0]
	for _, m := range *out {
		if m.Category == "trap_workflow_secrets" {
			v := m.Value
			// Ambient-token filter (corpus adjudication 2026-12-21):
			// secrets.GITHUB_TOKEN is the routine token every workflow
			// receives; passing it to a community action is standard
			// practice. The campaign shape is org-level crown-jewel
			// secrets (OPS_GITHUB_TOKEN/DEPLOY_PAT/custom org secrets).
			if !strings.Contains(v, "OPS_GITHUB_TOKEN") &&
				!strings.Contains(v, "DEPLOY_PAT") &&
				!strings.Contains(v, "secrets.GITHUB_TOKEN") {
				// some non-ambient custom secret — keep
			} else if strings.Contains(v, "OPS_GITHUB_TOKEN") ||
				strings.Contains(v, "DEPLOY_PAT") {
				// crown-jewel secrets — keep, fall through to namespace filter
			} else if !containsNonAmbientSecret(v) {
				continue // only the ambient GITHUB_TOKEN — drop
			}
			i := strings.Index(v, "uses")
			if i >= 0 {
				rest := v[i:]
				if j := strings.Index(rest, ":"); j >= 0 {
					rest = rest[j+1:]
					for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '"' || rest[0] == '\\' || rest[0] == '\t') {
						rest = rest[1:]
					}
					if k := strings.Index(rest, "/"); k > 0 {
						if verified[strings.ToLower(rest[:k])] {
							continue
						}
					}
				}
			}
		}
		kept = append(kept, m)
	}
	*out = kept
}

// containsNonAmbientSecret reports whether the matched text references a
// secret other than the ambient GITHUB_TOKEN (case-insensitive).
func containsNonAmbientSecret(v string) bool {
	lower := strings.ToLower(v)
	for _, pat := range []string{"ops_github_token", "deploy_pat"} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	// any secrets.<NAME> where NAME != github_token
	idx := 0
	for {
		j := strings.Index(lower[idx:], "secrets.")
		if j < 0 {
			return false
		}
		rest := lower[idx+j+len("secrets."):]
		name := ""
		for k := 0; k < len(rest) && (rest[k] >= 'a' && rest[k] <= 'z' || rest[k] >= '0' && rest[k] <= '9' || rest[k] == '_'); k++ {
			name += string(rest[k])
		}
		if name != "" && name != "github_token" {
			return true
		}
		idx += j + len("secrets.")
	}
}
