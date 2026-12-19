package detectors

import "regexp"

// Multi-segment ID context gate (2026-12-19).
//
// The generic multi-segment uppercase-ID pattern (intended for personal ID
// codes like SHERZ.790015.S9.027) fired on PUBLIC reference identifiers
// across our own repos: CVE/GO/DLA vulnerability IDs, SOC2/ISO control
// references, org doc-control numbers (AG-ISMSPOL-2026-001), crypto suite
// names (AES-256-GCM), model names (GPT-5.6). Those are categorically not
// PII. Same disease as pii_dob (bare ISO dates), different organ: a public
// identifier namespace treated as a personal-ID shape.
//
// Exclusion rules (applied post-match, RE2 has no lookahead):
//  1. Known public/reference namespace prefixes (CVE, GHSA, GO, SOC2, AES...).
//  2. Any segment that is a 19xx/20xx year — the dominant doc-control shape
//     (AG-X-2026-001, FLASH-20261113-001, CVE-2026-12345).
//
// What remains fires at High, same rule id (baseline continuity).

// multiSegmentIDRegex is the original table pattern, now gated here.
var multiSegmentIDRegex = regexp.MustCompile(`\b[A-Z][A-Z0-9]{1,7}[-.][A-Z0-9]{0,7}\d[A-Z0-9]*[-.][A-Z0-9]{0,7}\d?[A-Z0-9]*(?:[-.][A-Z0-9]{0,7}\d?[A-Z0-9]*){0,2}\b`)

// multiSegmentIDYear matches a segment that is a calendar year.
var multiSegmentIDYear = regexp.MustCompile(`(?:^|[-.])(?:19|20)\d{2}(?:[-.]|$)`)

// multiSegmentIDPublicPrefixes are public/reference identifier namespaces.
// Measured from the 2026-12-19 org-baseline census (230 findings) plus the
// standard public-ID namespaces sharing those shapes.
var multiSegmentIDPublicPrefixes = []string{
	// vulnerability / advisory namespaces
	"CVE", "CWE", "CAPEC", "GHSA", "GO", "DLA", "RHSA", "RHBA", "RHEA",
	"USN", "SB", "XSA", "VU#", "CERT", "CVE-", "ICS-", "FLASH", "IC3",
	"CISA", "KEV", "MSA", "ZDI",
	// our own public advisory namespace
	"AEGIS",
	// compliance / standard control references
	"SOC2", "ISO", "ISO27001", "ISO27002", "PCI", "HIPAA", "NIST", "FIPS",
	"RFC", "IEC", "GDPR", "CCPA", "SOC",
	// crypto suites, licenses, product/model names, technical identifiers
	"AES", "RSA", "SHA", "HMAC", "ECDSA", "GPT", "BSD", "MIT", "NP",
	"AGPL", "MPL", "LGPL", "APACHE",
}

// DetectMultiSegmentIDInFile scans file content for personal multi-segment
// ID codes, excluding public/reference identifier namespaces.
func DetectMultiSegmentIDInFile(path, content string) []Match {
	if content == "" {
		return nil
	}
	var out []Match
	for _, loc := range multiSegmentIDRegex.FindAllStringIndex(content, -1) {
		tok := content[loc[0]:loc[1]]
		// Exclusion scope: a match that ends on a separator is a truncation
		// of a larger identifier (the regex cannot cross lowercase, e.g.
		// "AG-ISO27001-SoA-2026-001" yields "AG-ISO27001-"). Judge publicity
		// on the full identifier run, and report the trimmed token.
		scope := tok
		if n := len(scope); n > 0 && (scope[n-1] == '-' || scope[n-1] == '.') {
			trimmed := scope[:n-1]
			end := loc[1]
			for end < len(content) && isIdentRune(content[end]) {
				end++
			}
			scope = content[loc[0]:end]
			tok = trimmed
		}
		if multiSegmentIDIsPublic(scope) {
			continue
		}
		out = append(out, Match{
			Category:   "pii_id_multisegment",
			Severity:   SeverityHigh,
			Confidence: 0.8,
			Value:      tok,
			Index:      loc[0],
			End:        loc[0] + len(tok),
		})
	}
	return out
}

// isIdentRune reports whether c can continue an identifier run.
func isIdentRune(c byte) bool {
	return c == '-' || c == '.' ||
		(c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// multiSegmentIDIsPublic reports whether the matched token belongs to a
// public/reference namespace: known first-segment prefix, or any segment
// that is a 19xx/20xx year (the dominant doc-control shape).
func multiSegmentIDIsPublic(tok string) bool {
	// First segment must exactly match a public namespace.
	seg := tok
	if i := indexAny(tok, "-."); i >= 0 {
		seg = tok[:i]
	}
	for _, p := range multiSegmentIDPublicPrefixes {
		if seg == p {
			return true
		}
	}
	// Year-segment rule: AG-ISO27001-SoA-2026-001, FLASH-20261113-001,
	// CVE-2026-12345 — no personal ID code carries a calendar-year segment.
	return multiSegmentIDYear.MatchString(tok)
}

func indexAny(s string, seps string) int {
	for i := 0; i < len(s); i++ {
		for j := 0; j < len(seps); j++ {
			if s[i] == seps[j] {
				return i
			}
		}
	}
	return -1
}
