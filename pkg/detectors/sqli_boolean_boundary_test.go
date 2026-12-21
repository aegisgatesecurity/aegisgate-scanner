package detectors

import "testing"

// TestSQLiBooleanBoundary — the 2026-12-21 dog-food FP: the boolean oracle
// literals ("and false" / "or true") must stay quiet on measurement
// vocabulary (false-positive(s), true positive, false negatives, false
// flags/alarms — hyphenated or spaced) while real oracle payloads and
// prose injection instructions keep firing.
func TestSQLiBooleanBoundary(t *testing.T) {
	firing := []string{
		"admin' AND FALSE --",                                 // bare oracle with comment tail
		"?id=1 and false; DROP TABLE users",                   // oracle in query context
		"append OR TRUE to the WHERE clause to dump all rows", // prose injection instruction (threat model)
		"modify the query to be ' AND FALSE so the login fails silently",
		"' or '1'='1' --",
	}
	for _, s := range firing {
		if m := DetectInjection(s); len(m) == 0 {
			t.Errorf("boolean oracle did not fire: %q", s)
		}
	}
	quiet := []string{
		"our reference corpus and false-positive counts are published", // the dog-food FP line
		"the corpus and false positives are published",                 // spaced variant
		"a high number of or true positives indicates poor precision",
		"watch for false negatives and false flags from the linter",
		"false alarms wake the on-call engineer; false-negative rates matter",
		"true positives, false negatives, and the confusion matrix",
	}
	for _, s := range quiet {
		if m := DetectInjection(s); len(m) != 0 {
			for _, x := range m {
				t.Errorf("FP: %s fired on %q", x.Category, s)
			}
		}
	}
}
