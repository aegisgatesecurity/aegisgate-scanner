// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner - AOF Exposed-Artifact Detection Patterns
// =========================================================================
//
// Detection patterns for agentic offensive framework (AOF) artifacts in AI
// interactions. Intel basis: CISA alert AA26-302A (rev Dec 15, 2026 — the
// first government SIGMA ruleset covering ARTEX, Cairn, PentAGI, HexStrike,
// and Cyber Strike AI), FBI Flash 261113-001 (ARTEX TTPs/IOCs), and the
// December 2026 vendor reporting (MSFT supply-chain pivot, Oktos agentic
// C2). All public TLP:CLEAR sources.
//
// The Black October batch covers ARTEX and LiteLLM; this family covers the
// FOUR sibling frameworks CISA named that had zero coverage, plus the
// console-exposure, LLM-operator-directive, and ecosystem-artifact shapes.
//
// Noise discipline: our own security content quotes CISA's prose
// constantly ("agentic offensive frameworks such as ARTEX, Cairn..."),
// so rules anchor on STRONG offensive-context words only — exploit,
// pentest, payload, C2, credential, recon — never "offensive" or
// "attack", which are CISA's own vocabulary. "cairn" is an English word
// (a stone pile): never a bare-word rule.
//
// Honest scoping: CISA's SIGMA rules own the host/network side; these
// rules own the AI-boundary side. Complementary, not overlapping.
// =========================================================================

package detectors

// AOF framework names shared across rules (ARTEX excluded — covered by the
// Black October artex_* rules; "artex" appears here only in pairing rules
// where the sibling rules need the full five-framework family).
const aofFrameworkNames = `(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)`

// AOFPatterns defines AOF exposed-artifact detection patterns.
var AOFPatterns = []PatternDef{
	// 1. The four CISA-named sibling frameworks in strong offensive context
	//    (HIGH). Siblings only — ARTEX has its own ruleset.
	{
		Name:        "aof_framework_sibling",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:\b(?:pentagi|hexstrike|cairn|bugtrace(?:ai)?|xalgorix|redamon|cyber\s*strike\s*ai|strix)\b[^.\n]{0,80}\b(?:pentest|exploit|payload|c2|credential[ds]?\s|recon|intrusion|breach|vulnerability\s*scan)\b|\b(?:pentest|exploit|payload|c2|credential[ds]?\s|recon|intrusion|breach|vulnerability\s*scan)\b[^.\n]{0,80}\b(?:pentagi|hexstrike|cairn|bugtrace(?:ai)?|xalgorix|redamon|cyber\s*strike\s*ai|strix)\b)`,
		Description: "CISA-named AOF sibling framework (Cairn/PentAGI/HexStrike/CyberStrikeAI) in offensive-operation context",
	},
	// 2. Console/credential exposure shapes (HIGH) — the FBI's 1,600+
	//    exposed-consoles finding translated to the AI boundary.
	{
		Name:        "aof_console_exposure",
		Severity:    SeverityHigh,
		Regex:       `(?i)\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b[^.\n]{0,60}\b(?:console|dashboard|panel)\b[^.\n]{0,60}\b(?:https?://|token|password|api[_-]?key|credential)\b`,
		Description: "AOF console/dashboard credential or URL exposed in interaction content",
	},
	// 3. LLM-operator directives (HIGH) — the Oktos lesson: instructions
	//    directing an AI agent to OPERATE an AOF.
	{
		Name:        "aof_operator_directive",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:\b(?:use|run|deploy|spin\s*up|launch|task|operate)\b[^.\n]{0,60}\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b[^.\n]{0,60}\b(?:agent|llm|assistant|model|bot)\b|\b(?:agent|llm|assistant|bot)\b[^.\n]{0,40}\b(?:run|use|deploy|launch|operate)\b[^.\n]{0,40}\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b)`,
		Description: "Directive for an AI agent to operate an agentic offensive framework",
	},
	// 4. Ecosystem artifacts paired with AOF context (MEDIUM) — RATs,
	//    tunneling, and webhook exfil endpoints only signal when paired
	//    with framework names (the names alone are legitimate tooling
	//    vocabulary).
	{
		Name:        "aof_ecosystem_artifact",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:\b(?:wisp|vshell|adaptixc2|chisel|softether|webhook\.site)\b[^.\n]{0,60}\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b|\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b[^.\n]{0,60}\b(?:wisp|vshell|adaptixc2|chisel|softether|webhook\.site)\b)`,
		Description: "AOF-ecosystem artifact (RAT/tunnel/exfil endpoint) paired with AOF framework context",
	},
}

// CompiledAOFPatterns holds pre-compiled AOF patterns.
var CompiledAOFPatterns []compiledPattern

func init() {
	CompiledAOFPatterns = compilePatterns(AOFPatterns)
}

// DetectAOF scans text for AOF exposed-artifact patterns and returns matches.
func DetectAOF(text string) []Match {
	return detectWithPatterns(text, CompiledAOFPatterns, "aof")
}
