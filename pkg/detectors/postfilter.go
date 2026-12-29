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

// ApplyPostFilters drops category-scoped benign shapes from a match set.
// Called at the DetectAll pipeline choke point so every consumer (scanner,
// walker, CI gate) inherits the corrections.
func ApplyPostFilters(matches []Match) []Match {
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
		}
		out = append(out, m)
	}
	return out
}
