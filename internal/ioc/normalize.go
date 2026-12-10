// SPDX-License-Identifier: Apache-2.0

package ioc

import "strings"

// normalizeValue trims surrounding whitespace from a raw feed value. It
// deliberately does NOT lower-case: value case is part of the upstream
// fingerprint space, and fingerprint stability across runs matters more than
// cosmetic normalisation. Defanged values ([.], hxxp) are passed through
// untouched; if a feed ever ships defanged values the founder sees them as-is.
func normalizeValue(v string) string { return strings.TrimSpace(v) }

// normalizeSeverity maps a feed severity/confidence label onto the scanner
// severity vocabulary. Unknown or empty labels return "" (unspecified) rather
// than inventing a rank; rank() already treats "" as the lowest tier.
func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return ""
	}
}
