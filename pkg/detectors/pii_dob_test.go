package detectors

import "testing"

// TestPIIDobContextGate (2026-12-18): bare ISO-8601 dates are timestamps,
// not PII. The unlabeled ISO alternative was 53% of all org baselines
// (1,807/3,393 entries — changelog dates, frontmatter, release notes).
// Labeled ISO dates and US-order forms remain High findings.
func TestPIIDobContextGate(t *testing.T) {
	// Fire: labeled ISO dates.
	for _, s := range []string{
		"DOB: 1990-05-14",
		"DOB 1990-05-14",
		"date of birth: 1985-3-22",
		"Date of Birth: 1985-03-22",
		"born on 2001-12-01",
		"born 1972-11-30",
		"d.o.b.: 1965-02-28",
	} {
		if !hasRule(DetectPIIUSCore(s), "pii_dob_iso") {
			t.Errorf("expected pii_dob_iso for %q", s)
		}
	}
	// Fire: US-order forms, unlabeled (plausible in records/forms).
	for _, s := range []string{
		"patient 05/14/1990 admitted",
		"DOB not given, form shows 5.14.1990",
		"12-18-2026 record date",
	} {
		if !hasRule(DetectPIIUSCore(s), "pii_dob") {
			t.Errorf("expected pii_dob for %q", s)
		}
	}
	// Quiet: the FP class — bare ISO dates everywhere.
	for _, s := range []string{
		"released 2026-12-18",
		"date: 2026-12-17",
		"- 2024-01-15: fixed the bug",
		"Copyright (c) 2019-2026 AegisGate Security",
		"2026-12-18T17:44:51Z digest",
		"valid through 2030-01-01 per policy",
		"timestamp=2026-11-23",
	} {
		for _, m := range DetectPIIUSCore(s) {
			if m.Category == "pii_dob" || m.Category == "pii_dob_iso" {
				t.Errorf("FP: %q fired %s", s, m.Category)
			}
		}
	}
	// Quiet: label without an adjacent ISO date must not leak.
	for _, s := range []string{
		"DOB field is below; the entry was logged 2026-12-18",
		"born in Ohio",
	} {
		for _, m := range DetectPIIUSCore(s) {
			if m.Category == "pii_dob_iso" {
				t.Errorf("FP: %q fired pii_dob_iso (label too far from date)", s)
			}
		}
	}
}
