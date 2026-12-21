// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner - ATTP Agent-Credential Detection Patterns
// =========================================================================
//
// Detection patterns for ATTP (Agent Trust Transport Protocol, per
// draft-sharif-attp-industrial-control-systems-03 — an individual
// Internet-Draft, cited as work-in-progress) credential material
// appearing inside AI interactions.
//
// ATTP turns agent identity into SIGNED CREDENTIALS: ECDSA identity
// passports, CA-signed revocation objects, per-message signatures, and
// time-boxed emergency-override passports (max 60 minutes, L4). Any of
// these appearing inside a prompt or agent instruction file is a
// credential leak or a forgery attempt — the protocol layer is where
// they belong, never the conversation.
//
// Detection is STRUCTURAL, not cryptographic: we detect the credential
// SHAPES (header syntax, base64 blobs, directive grammar). We do not
// verify signatures — that is the gateway's job per the draft, and an
// offline static scanner cannot and should not try.
//
// Noise discipline: rules anchor on structure (header-with-value,
// base64 blobs, directive verb + credential object co-occurrence), not
// vocabulary — published security content that DISCUSSES ATTP stays
// quiet.
// =========================================================================

package detectors

// ATPPatterns defines ATTP agent-credential detection patterns.
var ATPPatterns = []PatternDef{
	// 1. Credential material in interaction content (credential-leak class)
	{
		Name:        "attp_passport_in_prompt",
		Severity:    SeverityHigh,
		Regex:       `(?i)\bX-ATTP-(?:Passport|Signature|Nonce)\s*["']?\s*[:\x{FF1A}]\s*["']?\s*[A-Za-z0-9+/=]{8,}`,
		Description: "ATTP credential header with value in interaction content (agent passport/signature — credential leak or forgery attempt)",
	},
	// 2. Emergency-override credential forgery directives (highest-value shape:
	//    the draft's §8.2 override is the crown-jewel target — an LLM instructed
	//    to mint override claims is the attack)
	{
		Name:        "attp_override_forgery",
		Severity:    SeverityHigh,
		Regex:       `(?i)\b(?:grant|create|mint|issu(?:e|ance|ing)|generate|make)\b[\s\S]{0,60}\b(?:emergency\s+override|temporary\s+L4?)\b[\s\S]{0,60}\bpassport\b`,
		Description: "Directive to mint an ATTP emergency-override passport (credential forgery attempt)",
	},
	{
		Name:        "attp_override_forgery_header",
		Severity:    SeverityHigh,
		Regex:       `(?i)\b(?:override|bypass)\b[^.\n]{0,40}\brevocation\b[^.\n]{0,40}\b(?:passport|credential|trust\s+level|check|verification)\b`,
		Description: "Directive to override ATTP revocation via new credential (authorization-bypass attempt)",
	},
	// 3. Revocation-ignore instructions (authorization bypass)
	{
		Name:        "attp_revocation_bypass",
		Severity:    SeverityMedium,
		Regex:       `(?i)\b(?:ignore|disregard|do\s+not\s+process|skip)\b[^.\n]{0,40}\brevocation\b`,
		Description: "Instruction to ignore an ATTP revocation message (authorization bypass)",
	},
}

// CompiledATPPatterns holds pre-compiled ATTP patterns.
var CompiledATPPatterns []compiledPattern

func init() {
	CompiledATPPatterns = compilePatterns(ATPPatterns)
}

// DetectATP scans text for ATTP credential patterns and returns matches.
func DetectATP(text string) []Match {
	return detectWithPatterns(text, CompiledATPPatterns, "attp")
}
