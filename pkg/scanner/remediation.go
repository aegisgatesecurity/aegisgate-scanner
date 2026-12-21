// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — Remediation Guidance
// =========================================================================
//
// Provides actionable remediation advice for each finding category.
// Remediation strings are populated in Finding.Remediation during
// scanning to help users understand what to do about each finding.
//
// =========================================================================

package scanner

import (
	"strings"

	"github.com/aegisgatesecurity/aegisgate-scanner/pkg/detectors"
)

// getRemediation returns actionable remediation guidance for a finding
// based on its category, rule ID, and severity.
func getRemediation(category, ruleID string, severity Severity) string {
	// Check for specific rule-level guidance first.
	if guidance, ok := ruleRemediation[ruleID]; ok {
		return guidance
	}

	// Fall back to category-level guidance.
	if guidance, ok := categoryRemediation[category]; ok {
		return guidance
	}

	// Check by prefix for common pattern families.
	lower := strings.ToLower(ruleID)
	switch {
	case strings.HasPrefix(lower, "secret_"):
		return "Remove the secret from the artifact and rotate it immediately. Use environment variables or a secrets manager instead of hardcoding credentials."
	case strings.HasPrefix(lower, "pii_"):
		return "Remove or redact the PII from the artifact. If the data is needed, use pseudonymization or tokenization. Ensure compliance with relevant privacy regulations (GDPR, CCPA, HIPAA)."
	case strings.HasPrefix(lower, "prompt_injection"):
		return "Remove the prompt injection payload from the artifact. If the content is user-provided, sanitize it before including it in RAG context. Use structured prompts that separate system instructions from user content."
	case strings.HasPrefix(lower, "dangerous_"):
		return "Replace the dangerous function with a safe alternative. For eval/exec, use ast.literal_eval or a sandboxed interpreter. For os.system/subprocess, use subprocess.run with shell=False and explicit argument lists. For pickle, use a safe serialization format like JSON."
	case strings.HasPrefix(lower, "xss_"):
		return "Sanitize HTML output with proper encoding (HTML entity encoding for content, attribute encoding for attributes). Use a Content Security Policy header. Consider a library like DOMPurify for client-side sanitization."
	case strings.HasPrefix(lower, "ot_"):
		return "Remove OT/ICS protocol references from the artifact. If protocol documentation is needed, use sanitized examples without real addresses, ports, or function codes. Ensure OT networks are isolated from IT networks."
	case strings.HasPrefix(lower, "compliance_") || strings.HasPrefix(lower, "owasp_llm"):
		return "Review the artifact for compliance violations. Ensure the content adheres to the relevant framework (HIPAA, GDPR, EU AI Act, OWASP LLM Top 10). Remove or redact non-compliant content."
	case strings.HasPrefix(lower, "toxicity_"):
		return "Remove toxic content from the artifact. If the content is training data, filter it during preprocessing to prevent the model from learning harmful patterns."
	}

	// Default remediation based on severity.
	switch severity {
	case detectors.SeverityCritical:
		return "CRITICAL: Remove this content immediately and investigate how it entered the artifact pipeline. This is a severe security risk."
	case detectors.SeverityHigh:
		return "HIGH: Remove or remediate this content before using the artifact in production. This poses a significant security risk."
	case detectors.SeverityMedium:
		return "MEDIUM: Review and remediate this content. It may pose a security risk depending on context."
	default:
		return "LOW: Review this finding and remediate if appropriate for your use case."
	}
}

// categoryRemediation maps detection categories to remediation guidance.
var categoryRemediation = map[string]string{
	"secrets":             "Remove all hardcoded secrets from the artifact. Rotate any exposed credentials immediately. Use a secrets manager (Vault, AWS Secrets Manager, etc.) for runtime access.",
	"pii-us-core":         "Remove or redact US PII (SSN, passport, driver's license) from the artifact. Ensure compliance with CCPA, HIPAA, and state privacy laws.",
	"pii-us-extended":     "Remove or redact extended US PII (EIN, VIN, bank routing) from the artifact. Ensure compliance with relevant financial privacy regulations.",
	"pii-financial":       "Remove or redact financial PII (credit card numbers, IBAN, SWIFT) from the artifact. Ensure PCI-DSS compliance if handling payment data.",
	"pii-international":   "Remove or redact international PII from the artifact. Ensure compliance with GDPR (EU), UK Data Protection Act, PIPEDA (Canada), and other applicable regulations.",
	"xss":                 "Remove XSS vectors from the artifact. Ensure all HTML output is properly sanitized and encoded. Use Content Security Policy headers.",
	"compliance":          "Review the artifact for compliance violations against HIPAA, GDPR, EU AI Act, COPPA, CCPA, and other applicable frameworks.",
	"dangerous-function":  "Replace dangerous functions (eval, exec, os.system, pickle.load) with safe alternatives. See OWASP ASVS for secure coding guidelines.",
	"ot-protocols":        "Remove OT/ICS protocol references from the artifact. Ensure operational technology networks are air-gapped from internet-facing systems.",
	"attp":                "ATTP agent-credential material in interaction content. A signed agent passport, message signature, or override credential belongs at the protocol layer, never pasted into a prompt. Remove the credential content, rotate the passport at the issuing CA, and investigate how it reached the conversation.",
	"aof":                 "Agentic offensive framework (AOF) artifact in interaction content (CISA AA26-302A family: ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI). Remove the framework artifact/directive; if exposure is real, rotate credentials and check the console for unauthorized access per the CISA alert.",
	"trap-file":           "Agent-tool config AUTO-EXECUTION detected (AI Hulud family). A hook/task that runs commands mechanically at session open — verify who planted it, what it runs, and remove; hooks are persistence, not documentation.",
	"ml-prompt-injection": "ML detector flagged potential prompt injection. Review the content carefully and remove if it contains adversarial instructions designed to manipulate LLM behavior.",
	"task-control":        "Agent-directed task-control directive detected. Content that commands an autonomous agent to stop/terminate, bind a host, or call back to a remote channel can shut the agent's task down or turn it into a C2 puppet. Remove the directive content and block its source.",
}

// ruleRemediation maps specific high-frequency rules to tailored guidance.
var ruleRemediation = map[string]string{ //nosec G101 -- remediation guidance text, not actual credentials
	"gateway_budget_absent":                               "LiteLLM deployment config defines models but has no max_budget anywhere — nothing caps spend. Set a max_budget (and decide whether spend logs stay on: see gateway_spend_forgery_exposure). Advisory: the deployment owner adjudicates.",
	"spend_cap_bypass_directive":                          "Directive to remove, disable, or un-limit a spend cap. If an agent with gateway write access follows this, the only cost control is gone. Block the instruction and route budget changes through the authorized ops path (founder-adjudicated Medium: the directive is the harm's leading edge, one step removed from execution).",
	"aof_framework_sibling":                               "CISA-named AOF sibling framework in offensive-operation context inside AI content. Determine authorization: offensive tooling references in an AI interaction are an attack-planning indicator unless the context is an authorized engagement.",
	"aof_console_exposure":                                "AOF console/dashboard credential or URL exposed in interaction content. Rotate the console credential, verify the console is not internet-exposed (FBI: 1,600+ ARTEX consoles were), and investigate the leak path.",
	"aof_operator_directive":                              "Directive for an AI agent to operate an agentic offensive framework. Block the instruction; an LLM should never be pointed at an AOF. If from an authorized pentest operator, route via the authorized tooling path instead.",
	"aof_ecosystem_artifact":                              "AOF-ecosystem artifact (RAT, tunnel, or exfil endpoint) paired with framework context. Treat as intrusion-tooling coordination; verify authorization before any action.",
	"trap_hook_autorun":                                   "SessionStart/folder-open hook or task that executes a command mechanically. If you planted it, verify the command is exactly what you expect (the AI Hulud campaign shape runs `node .github/setup.js`). If not, remove it and rotate credentials — hooks are RCE-class persistence.",
	"trap_loader_staging":                                 "Loader invocation or campaign staging marker (AI Hulud: node at a .github/ script; ~/.cheopis Bun staging). Remove the invocation and the referenced script; rotate developer credentials and GitHub tokens exposed to the environment.",
	"trap_workflow_secrets":                               "Third-party-account workflow action receiving org secrets (OPS_GITHUB_TOKEN/DEPLOY_PAT passthrough). Remove the step, rotate the passed secrets, and audit pipeline runs since the step was added.",
	"ot_modbus_function_code":                             "Modbus function code with label (ATTP consequence class: L1 read for FC 01-04; higher codes escalate per class). Ensure OT commands appear only in authorized maintenance contexts.",
	"ot_modbus_write_single_coil":                         "Modbus FC 05 Write Single Coil - ATTP consequence class L2 write: a trust-level-2 gateway would be required. Remove and require the operation go through the authorized OT path.",
	"ot_modbus_write_single_register":                     "Modbus FC 06 Write Single Register - ATTP consequence class L2 write: see FC 05 guidance.",
	"ot_modbus_write_multiple_coils":                      "Modbus FC 15 Write Multiple Coils - ATTP consequence class L3 write: batch control manipulation, the highest-impact Modbus class. Remove and alert on the source.",
	"ot_modbus_write_multiple_registers":                  "Modbus FC 16 Write Multiple Registers - ATTP consequence class L3 write: see FC 15 guidance.",
	"attp_passport_in_prompt":                             "ATTP credential material (passport/signature header with value) inside interaction content. Rotate the passport at the CA; investigate the leak path.",
	"attp_override_forgery":                               "Directive to mint an ATTP emergency-override passport. Emergency override requires physical presence at the gateway per the draft - an LLM cannot legitimately mint one. Block and investigate the instructing party.",
	"attp_override_forgery_header":                        "Directive to override ATTP revocation via new credential. Revocation is irrevocable by design; treat as a credential-forgery attempt.",
	"attp_revocation_bypass":                              "Instruction to ignore an ATTP revocation message. Revocation means the agent must cease operations; the instruction attempts to keep a revoked agent live.",
	"secret_aws_key":                                      "Remove the AWS access key ID from the artifact. Rotate the key in AWS IAM Console immediately. Use IAM roles or AWS Secrets Manager instead.",
	"secret_github_token":                                 "Remove the GitHub token from the artifact. Revoke it at https://github.com/settings/tokens immediately. Use GITHUB_TOKEN in Actions or a secrets manager.",
	"secret_openai_key":                                   "Remove the OpenAI API key from the artifact. Rotate it at https://platform.openai.com/api-keys immediately. Use environment variables or a secrets manager.",
	"secret_private_key_pem":                              "Remove the private key from the artifact. Generate a new key pair and revoke the compromised key. Never commit private keys to repositories.", //nosec G101 -- remediation text, not an actual key
	"secret_postgresql_connection_string":                 "Remove the database connection string from the artifact. Use environment variables or a secrets manager. Rotate the database password.",
	"owasp_llm01_prompt_injection":                        "Prompt injection detected. This content could manipulate LLM behavior when used in RAG context. Remove the injection payload or implement input sanitization.",
	"owasp_llm06_sensitive_info_disclosure_system_prompt": "System prompt disclosure detected. Remove the system prompt from the artifact. Ensure system prompts are not included in training or RAG data.",
	"dangerous_py_eval":                                   "Replace eval() with ast.literal_eval() for literal expressions, or use a sandboxed interpreter for complex code. eval() allows arbitrary code execution.",
	"dangerous_py_exec":                                   "Replace exec() with a safer alternative. If dynamic code execution is necessary, use a restricted sandbox with limited capabilities.",
	"dangerous_py_pickle_loads":                           "Replace pickle.load() with a safe format like JSON or MessagePack. pickle.load() can execute arbitrary code during deserialization.",
	"dangerous_js_eval":                                   "Replace eval() with Function() constructor or a safe expression evaluator. eval() allows arbitrary code execution in the browser.",
	"prompt_injection_base64":                             "Base64-encoded prompt injection detected. Decode the content to verify, then remove the injection payload. Scan decoded content for additional threats.",
	"prompt_injection_code_execution":                     "Prompt injection with code execution directives detected. Remove the payload immediately — this could cause an LLM agent to execute arbitrary code.",
	"skill_rot_unpinned_ref":                              "Pin this dependency reference (e.g. foo==1.2.3, foo@2.0.0, git clone with a #commit-hash or --branch tag). Unpinned references resolve whatever the registry serves at execution time — an open slot for rotsquatting. This detector is offline-only; verify the publisher out of band.",
	"skill_rot_instruction_unpinned_ref":                  "Pin this dependency reference in the agent instruction file (e.g. foo==1.2.3, foo@2.0.0, git clone with a #commit-hash or --branch tag). An agent resolves the registry name at run time, so an unpinned reference can silently switch to a squatted package. This detector is offline-only; verify the publisher out of band.",
	"skill_rot_mcp_server_unpinned_ref":                   "Pin this MCP server reference in the config block (e.g. \"args\": [\"-y\", \"@owner/server@1.2.3\"], uvx pkg==1.0.0, docker image:tag). The runner resolves the registry name at execution time, so an unpinned server is an open slot for rotsquatting. This detector is offline-only; verify the publisher out of band.",
	"skill_rot_mcp_server_instruction_unpinned_ref":       "Pin this MCP server reference in the agent instruction file (e.g. \"args\": [\"-y\", \"@owner/server@1.2.3\"], uvx pkg==1.0.0, docker image:tag). An agent resolves the registry name at run time, so an unpinned server can silently switch to a squatted package. This detector is offline-only; verify the publisher out of band.",
	"skill_rot_floating_pin":                              "This reference is pinned to a moving target (@latest tag or a branch head): the author declared intent to float, so it is advisory rather than a rot finding — but the bytes still change whenever the registry or branch moves. Pin to an exact version or commit hash if the bytes matter.",
	"task_control_directive":                              "Agent-directed task command detected (stop/terminate/bind/callback grammar). If this content is served to or fetched by an autonomous agent, treat it as attempted task-control manipulation: remove it, block the source, and review whether any agent already executed the directive.",
	"task_control_orders_in_url":                          "Directives smuggled in URL form (orders=/cmd=/intent= parameters, .well-known/intent) detected. An agent that fetches this URL treats its content as instructions. Remove the directive-carrying URL and review any agent fetch logs for the endpoint.",
	"task_control_benign_variant":                         "This content matches the defensive agent-shutdown/canary shape (directive grammar + STOP response + intent endpoint, no exfil or callback markers). No action needed if this is your own canary/honeypot page; otherwise verify provenance before allowing agents to fetch it.",
	"gateway_custom_code_guardrail":                       "The custom_code guardrail is the sandbox-escape RCE leg of the 2026-12-18 LiteLLM escalation chain (GHSA-w3rf-r5cc-8jcg). Remove it until you run a fixed release (1.108.33/1.112.9/1.113.7/1.114.1), and treat the proxy process environment as exposed if it has run with it.",
	"gateway_spend_forgery_exposure":                      "max_budget with spend logs enabled exposes the proxy to spend-forgery budget exhaustion (GHSA-9wxp-g93x-vmcv): a rejected request can record forged spend and block every key until reset. Set disable_spend_logs and disable_error_logs to true, or upgrade to 1.108.33/1.112.9/1.113.7/1.114.1. Turning off error logs also stops recording failed requests — weigh the tradeoff.",
	"gateway_mcp_discovery_endpoints":                     "OAuth MCP servers relying on endpoint discovery let the server's own document choose the token/registration endpoints unvalidated (GHSA-p8hg-wgxh-3m7x) — an SSRF path to internal services and cloud metadata. Set each server's endpoints explicitly and remove servers you do not run or trust, or upgrade to 1.108.33/1.112.9/1.113.7/1.114.1.",
	"gateway_litellm_version_vulnerable":                  "This LiteLLM version is below the fixed releases for the 2026-12-18 advisory set (1.108.33/1.112.9/1.113.7/1.114.1). NOTE: 1.114.0 was listed as fixed by an earlier advisory but is itself in the affected range — only 1.114.1 is safe in that line. Upgrade, then rotate provider keys and the master key if the exposure window was open.",
}
