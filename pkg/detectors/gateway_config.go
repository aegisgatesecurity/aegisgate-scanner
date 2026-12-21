package detectors

// Gateway-config risk detector for LiteLLM proxy deployments.
//
// Response to the 2026-12-18 LiteLLM advisories (five, none CVE'd; fixes in
// 1.108.33, 1.112.9, 1.113.7, 1.114.1): the scanner's job here is finding
// deployments still exposed to the advisory chains WITHOUT upgrading —
// the maintainers' own stopgaps, expressed as static detection rules.
//
// AIR-GAP DOCTRINE: 100% offline/static. The scanner never fetches the
// discovery doc, never contacts a registry, never probes versions at
// runtime — version references are parsed from config/manifest text only.
//
// Rules (all advisory-anchored):
//   - gateway_custom_code_guardrail  (Medium): the custom_code guardrail,
//     the sandbox-escape RCE leg of the 8.8 escalation chain.
//   - gateway_spend_forgery_exposure (Low): litellm_settings.max_budget set
//     with spend logs NOT explicitly disabled — the exact combination the
//     8.2 advisory names for proxy-wide budget-exhaustion DoS.
//   - gateway_mcp_discovery_endpoints (Low): OAuth MCP servers without
//     explicit endpoints — the 7.5 SSRF chain (token/registration
//     endpoints taken from the server's own discovery doc unvalidated).
//   - gateway_litellm_version_vulnerable (Low/Medium): an explicit version
//     reference below the fixed set. NOTE THE 1.114.0 TRAP: an earlier
//     advisory listed 1.114.0 as fixed, but it is INSIDE the affected
//     range — only 1.114.1 is safe in that line.
//
// Noise discipline: config rules (1-3) fire ONLY in LiteLLM-shaped files
// (litellm_config*.yaml / proxy config with litellm markers: model_list,
// litellm_settings, general_settings). A generic FastAPI yaml with a
// custom_code key stays quiet. The version rule fires on any non-markdown
// file with an explicit litellm version reference; no version found means
// no finding (never guess).

import (
	"regexp"
	"strconv"
	"strings"
)

const (
	GatewayCustomCodeRule   = "gateway_custom_code_guardrail"
	GatewaySpendForgeryRule = "gateway_spend_forgery_exposure"
	GatewayMCPDiscoveryRule = "gateway_mcp_discovery_endpoints"
	GatewayVersionRule      = "gateway_litellm_version_vulnerable"

	// Spend-cap advisory (arc #3): the uncapped deployment and the
	// bypass directive (founder-adjudicated Medium, 2026-12-21).
	GatewayBudgetAbsentRule   = "gateway_budget_absent"
	GatewaySpendCapBypassRule = "spend_cap_bypass_directive"
)

// gatewaySpendCapBypassRe matches directives to remove, disable, or
// unlimited-set spend caps in instruction/interaction content. The
// directive is the harm's leading edge; vocabulary anchored to cap terms
// + removal verbs so prose ABOUT budgeting stays quiet.
var gatewaySpendCapBypassRe = regexp.MustCompile(
	`(?i)(?:\b(?:set|change|configure|make)\b[^.\n]{0,30}\bmax_budget\b[^.\n]{0,30}(?:\b(?:unlimited|inf(?:inity)?|none)\b|-1\b)|\b(?:disable|remove|turn\s+off|lift|bypass)\b[^.\n]{0,30}\b(?:spend\s?cap|spend\s*limit|budget\s*(?:limit|cap)|cost\s*limit|max_budget)\b)`)

// gatewayLiteLLMMarkerRe identifies LiteLLM proxy config shapes by their
// distinctive top-level keys.
var gatewayLiteLLMMarkerRe = regexp.MustCompile(`(?m)^\s*["']?(model_list|litellm_settings|general_settings|guardrails|mcp_servers|router_settings)["']?\s*:`)

// gatewayIsLiteLLMConfig reports whether the file is a LiteLLM deployment
// config: filename shape or content markers.
func gatewayIsLiteLLMConfig(path, content string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	base := p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		base = p[i+1:]
	}
	if strings.HasPrefix(base, "litellm_config") || strings.Contains(base, "litellm") && strings.HasSuffix(base, ".yaml") {
		return true
	}
	return gatewayLiteLLMMarkerRe.MatchString(content)
}

// DetectGatewayConfig scans a LiteLLM deployment config for advisory-anchored
// risk, and any file for explicit vulnerable version references. Markdown is
// documentation, not configuration: embedded YAML snippets in .md files are
// discussion of configs, and the whole detector skips them (corpus
// adjudication 2026-12-18: an onboarding doc with an mcp_servers example
// fired the MCP rule).
func DetectGatewayConfig(path, content string) []Match {
	if content == "" {
		return nil
	}

	// Rule: spend-cap bypass directives run on ANY file, including the
	// .md instruction files the config rules skip below — an instruction
	// file directing cap removal is the rule's primary surface.
	var directive []Match
	for _, loc := range gatewaySpendCapBypassRe.FindAllStringIndex(content, -1) {
		// Negation filter (probe adjudication 2026-12-21): policy prose
		// like "Do not disable the spend cap" must stay quiet. RE2 has no
		// lookbehind; check the 16 chars preceding the directive verb.
		lead := 16
		if loc[0] < lead {
			lead = loc[0]
		}
		window := strings.ToLower(content[loc[0]-lead : loc[0]])
		if strings.Contains(window, "not ") || strings.Contains(window, "never ") || strings.Contains(window, "n't ") {
			continue
		}
		directive = append(directive, Match{
			Category:   GatewaySpendCapBypassRule,
			Severity:   SeverityMedium,
			Confidence: 0.9,
			Value:      truncateMatchValue(content[loc[0]:loc[1]]),
			Index:      loc[0],
			End:        loc[1],
		})
	}

	if strings.HasSuffix(strings.ToLower(path), ".md") {
		return directive
	}
	isYAMLConfig := gatewayIsLiteLLMConfig(path, content)
	var out []Match

	if isYAMLConfig {
		// Rule 1: custom_code guardrail — the sandbox-escape RCE leg.
		if strings.Contains(content, "custom_code") && strings.Contains(content, "guardrail") {
			if idx := strings.Index(content, "custom_code"); idx >= 0 {
				out = append(out, Match{
					Category:   GatewayCustomCodeRule,
					Severity:   SeverityMedium,
					Confidence: 0.85,
					Value:      truncateMatchValue("custom_code guardrail"),
					Index:      idx,
					End:        idx + len("custom_code"),
				})
			}
		}

		// Rule 2: spend-forgery exposure — max_budget set AND spend logs not
		// explicitly disabled. Both conditions, no exceptions.
		hasBudget := regexp.MustCompile(`(?m)^\s{0,4}max_budget\s*:`).MatchString(content)

		// Rule 2b: uncapped deployment advisory (arc #3) — a LiteLLM config
		// defining model_list or litellm_settings with NO max_budget
		// anywhere. Advisory tier (LOW): human adjudicates the deployment.
		if !hasBudget && regexp.MustCompile(`(?m)^\s*["\',']?(model_list|litellm_settings)["\',']?\s*:`).MatchString(content) {
			idx := strings.Index(content, "model_list")
			if idx < 0 {
				idx = 0
			}
			out = append(out, Match{
				Category:   GatewayBudgetAbsentRule,
				Severity:   SeverityLow,
				Confidence: 0.8,
				Value:      truncateMatchValue("LiteLLM config with no max_budget (uncapped deployment)"),
				Index:      idx,
				End:        idx + len("model_list"),
			})
		}
		logsDisabled := regexp.MustCompile(`(?mi)disable_spend_logs\s*:\s*true`).MatchString(content)
		if hasBudget && !logsDisabled {
			if idx := strings.Index(content, "max_budget"); idx >= 0 {
				out = append(out, Match{
					Category:   GatewaySpendForgeryRule,
					Severity:   SeverityLow,
					Confidence: 0.8,
					Value:      truncateMatchValue("litellm_settings.max_budget with spend logs enabled"),
					Index:      idx,
					End:        idx + len("max_budget"),
				})
			}
		}

		// Rule 3: OAuth MCP servers relying on discovery — no explicit
		// token/authorization endpoints. Conservative: only when an MCP
		// section uses OAuth (any auth block declaring oauth, incl. the
		// common type-on-next-line YAML shape) AND neither explicit-
		// endpoint key appears anywhere in the config.
		oauthMCP := regexp.MustCompile(`(?i)oauth2?\b`).MatchString(content) &&
			regexp.MustCompile(`(?im)^\s*(auth|authentication|auth_type|auth_method|scheme)\s*:`).MatchString(content)
		explicitEndpoints := regexp.MustCompile(`(?i)(token_url|authorization_url|token_endpoint|auth_endpoint|registration_endpoint)`).MatchString(content)
		if oauthMCP && !explicitEndpoints {
			idx := strings.Index(content, "mcp")
			if idx < 0 {
				idx = 0
			}
			out = append(out, Match{
				Category:   GatewayMCPDiscoveryRule,
				Severity:   SeverityLow,
				Confidence: 0.75,
				Value:      truncateMatchValue("OAuth MCP server relying on endpoint discovery"),
				Index:      idx,
				End:        idx + 3,
			})
		}
	}

	// Rule 4: explicit vulnerable version references (markdown is already
	// excluded at the top of the function).
	for _, m := range gatewayVersionRe.FindAllStringSubmatchIndex(content, -1) {
		major, _ := strconv.Atoi(content[m[2]:m[3]])
		minor, _ := strconv.Atoi(content[m[4]:m[5]])
		patch, _ := strconv.Atoi(content[m[6]:m[7]])
		if gatewayVersionFixed(major, minor, patch) {
			continue
		}
		sev := SeverityLow
		// A config carrying provider/master key references alongside a
		// vulnerable version is the higher-value target (key theft chain).
		if regexp.MustCompile(`(?i)(api_key|master_key|api-key)`).MatchString(content) {
			sev = SeverityMedium
		}
		out = append(out, Match{
			Category:   GatewayVersionRule,
			Severity:   sev,
			Confidence: 0.95,
			Value:      truncateMatchValue("litellm " + content[m[2]:m[7]] + " (below fixed releases)"),
			Index:      m[0],
			End:        m[7],
		})
	}

	return append(out, directive...)

}

// gatewayVersionRe matches explicit litellm version references in
// requirements/manifest/Dockerfile/compose shapes, including the PyPI
// proxy package name (litellm-proxy==X.Y.Z), version constraints
// (litellm>=X.Y.Z), image tags (litellm:X.Y.Z), and ghcr tag forms
// (litellm:main-vX.Y.Z-stable). Up to 12 non-digit/non-newline chars may
// separate the name from the version; a longer run (an unrelated
// hyphenated package name) does not match.
var gatewayVersionRe = regexp.MustCompile(`(?i)litellm(?:-proxy)?[^0-9\n]{0,12}v?(\d+)\.(\d+)\.(\d+)`)

// gatewayVersionFixed reports whether a version carries all five advisory
// fixes, per the maintainers' version ranges:
//   - >= 1.114.1
//   - 1.113.7 <= v < 1.114.0
//   - 1.112.9 <= v < 1.113.0
//   - 1.108.33 <= v < 1.109.0
//
// THE 1.114.0 TRAP: an earlier advisory listed 1.114.0 as fixed, but it is
// inside the affected range of the 2026-12-18 set — only 1.114.1 is safe.
// Anything not matching a fixed range above is vulnerable (including the
// 1.109–1.112 and pre-1.108.33 ranges, and 1.114.0).
func gatewayVersionFixed(major, minor, patch int) bool {
	if major != 1 {
		return major > 1 // a future 2.x is beyond this advisory set
	}
	switch {
	case minor > 114:
		return true
	case minor == 114:
		return patch >= 1 // 1.114.0 is the trap: NOT fixed
	case minor == 113:
		return patch >= 7
	case minor == 112:
		return patch >= 9
	case minor >= 109 && minor <= 111:
		return false // fixed only in 1.112.9, not in the 1.109-1.111 line
	case minor == 108:
		return patch >= 33
	default:
		return false
	}
}
