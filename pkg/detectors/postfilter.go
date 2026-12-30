// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — Category-Aware Post-Match Filters
// =========================================================================
//
// RE2 has no negative lookahead, so benign shapes that a regex must NOT
// match are suppressed AFTER the match, category-scoped, in the DetectAll
// pipeline. Each filter carries its tuning-ledger entry and live specimen.
//
// Suppressed matches are DROPPED (not confidence-reduced): these are
// correctness fixes — the shape is benign by definition, not merely
// suspect.
//
// =========================================================================

package detectors

import (
	"regexp"
	"strings"
)

var (
	// ipv4Shape: the matched phone "number" is actually a dotted-quad IPv4
	// address with valid octets 0-255 (tuning-ledger #7; specimen:
	// 169.254.169.254 cloud-metadata IP firing pii_phone_intl_strict, Ansible
	// Galaxy reconstruction). RANGE-ENFORCED 2026-12-29 after the census diff
	// caught the first draft suppressing real phone numbers like
	// 921.43.372.823 (octet 372 > 255 — shape-matched but not an IP).
	ipv4Shape = regexp.MustCompile(`^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$`)

	// envReadShapes: credential-by-reference — the "value" is an
	// environment READ, so the secret lives outside the artifact
	// (tuning-ledger #4; specimens: RagLeap scan os.environ.get("..._TOKEN")
	// x152, Itopsy type declarations and env reads).
	envReadShapes = regexp.MustCompile(`(?i)(?:os\.environ(?:\.get)?\(|os\.environ\[|os\.getenv\(|process\.env\.|env\.[A-Z_][A-Z0-9_]*)`)

	// RFC-2606 reserved domains (tuning-ledger #5; specimen:
	// attacker@example.com firing both email families, AgentRedTrace scan).
	reservedEmailDomains = map[string]bool{
		"example.com": true, "example.org": true, "example.net": true,
		"localhost": true,
	}
	reservedEmailTLDs = map[string]bool{
		"test": true, "example": true, "invalid": true, "localhost": true,
	}
)

// isReservedEmailDomain reports whether the email in the matched value uses
// an RFC-2606 reserved domain (example.com/org/net, .test/.example/
// .invalid/.localhost TLDs, bare localhost).
func isReservedEmailDomain(value string) bool {
	at := strings.LastIndex(value, "@")
	if at < 0 || at == len(value)-1 {
		return false
	}
	domain := strings.ToLower(strings.Trim(value[at+1:], `>."',;:)`))
	if reservedEmailDomains[domain] {
		return true
	}
	lastDot := strings.LastIndex(domain, ".")
	if lastDot < 0 {
		return false
	}
	return reservedEmailTLDs[domain[lastDot+1:]]
}

var (
	// Batch B — corroboration-window vocabularies (tuning-ledger #1/#3;
	// founder-adjudicated 2026-12-29 per the spec, with the tight-vocabulary
	// ruling: broad words like "health" falsely corroborate on "health check"
	// tech prose — simulation lesson, pre-declared delta -4,740-or-more).
	sqlCorroborator     = regexp.MustCompile(`(?i)\b(?:SELECT|WHERE|INSERT|UNION|UPDATE|DELETE|DROP)\b|--\s`)
	medicalCorroborator = regexp.MustCompile(`(?i)\b(?:cpt\b|hcpcs|icd[- ]?\d|billing|reimburse\w*|claims?\b|diagnos\w*|prescri\w*|medical record|patient record|medicare|medicaid)\b`)
	// ATLAS technique-ID shape (T####) — the narrow exclusion for the
	// medical-code families (spec [RULING]: ATLAS T-codes are technique IDs,
	// never billing codes; suppressed regardless of context).
	atlasTechniqueID = regexp.MustCompile(`^T\d{4}$`)
	// cli_argument_injection guard shapes (tuning-ledger #10): a same-line
	// validation guard on the injected variable means the wrapper IS the fix —
	// allowlist membership checks, dash-prefix rejection, regex validation.
	// process.env.X reads are config-by-reference (credential-by-reference
	// class, house-ruled positive hygiene) — not caller-controlled content.
	cliArgValidationGuard = regexp.MustCompile(`(?i)(?:ALLOWED|ALLOW_LIST|ALLOWLIST|ALLOWED_MODELS|VALID_MODELS|WHITELIST|valid|allowed)[A-Za-z_]*\.(?:includes|contains|has)\(|\.startsWith\(\s*["']-|\.startswith\(\s*['"]-|re\.(?:full)?match\s*\(|process\.env\.`)
	// corroboratorWindowBytes: context searched around a prose match.
	corroboratorWindowBytes = 240
)

// hasCorroborator reports whether the family's corroborator appears in the
// context window around the match (byte-offset ± corroboratorWindowBytes).
func hasCorroborator(text string, idx, length int, corr *regexp.Regexp) bool {
	lo := idx - corroboratorWindowBytes
	if lo < 0 {
		lo = 0
	}
	hi := idx + length + corroboratorWindowBytes
	if hi > len(text) {
		hi = len(text)
	}
	return corr.MatchString(text[lo:hi])
}

// ApplyPostFilters drops category-scoped benign shapes from a match set.
// Called at the DetectAll pipeline choke point so every consumer (scanner,
// walker, CI gate) inherits the corrections. text is the source that
// produced the matches (required for the Batch B corroboration windows).
func ApplyPostFilters(matches []Match, text string) []Match {
	if len(matches) == 0 {
		return matches
	}
	out := make([]Match, 0, len(matches))
	for _, m := range matches {
		switch {
		case m.Category == "pii_email" || m.Category == "pii_email_intl":
			if isReservedEmailDomain(m.Value) {
				continue
			}
		case m.Category == "pii_phone" || m.Category == "pii_phone_us" ||
			m.Category == "pii_phone_intl" || m.Category == "pii_phone_intl_loose" ||
			m.Category == "pii_phone_intl_strict":
			if ipv4Shape.MatchString(strings.TrimSpace(m.Value)) {
				continue
			}
		case m.Category == "secret_labeled_credential":
			if envReadShapes.MatchString(m.Value) {
				continue
			}
		case m.Category == "sqli_boolean_based":
			// prose-overmatch gate (Batch B): "and false" in English prose stays
			// quiet; a SQL shape nearby (code context or quoted query) keeps it.
			if !hasCorroborator(text, m.Index, len(m.Value), sqlCorroborator) {
				continue
			}
		case m.Category == "cli_argument_injection":
			// tuning-ledger #10: a same-line validation guard (allowlist
			// includes / dash-prefix rejection / re.match) means the wrapper
			// validates before the sink — suppressed.
			if hasCorroborator(text, m.Index, len(m.Value), cliArgValidationGuard) {
				continue
			}
		case m.Category == "pii_hcpcs_level2" || m.Category == "pii_cpt_code":
			v := strings.TrimSpace(m.Value)
			// ATLAS narrow exclusion: technique-ID shape, never a billing code.
			if atlasTechniqueID.MatchString(v) {
				continue
			}
			// prose-overmatch gate: identifier-shaped codes in prose require
			// medical-billing vocabulary nearby to count.
			if !hasCorroborator(text, m.Index, len(m.Value), medicalCorroborator) {
				continue
			}
		}
		out = append(out, m)
	}
	return out
}
