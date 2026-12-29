package detectors

import "testing"

// Batch B — the prose-overmatch corroboration windows (ledger #1/#3;
// spec .workingdirectory/spec-batchb-prose-overmatch.md, founder-approved
// 2026-12-29 incl. the tight-vocabulary ruling from the simulation lesson:
// broad words like "health" falsely corroborate on "health check" tech
// prose — the adjudicated set is the tight list below).
// |sh resolves to census-heuristic-only (no scanner rule fires on table
// cells — probe 2026-12-29), so the scanner build gates three families.
//
// Design: prose matches for these families require a family-specific
// corroborator within the match context window; code contexts carry their
// own corroborators naturally (SQL code has SQL keywords, medical claims
// have medical vocabulary). The ATLAS narrow exclusion: medical-family
// matches whose value is an ATLAS technique-ID shape (T####) are
// suppressed regardless of context.

// --- corroborated ATTACK rows: must KEEP firing ---

func TestBatchB_CorroboratedRowsStillFire(t *testing.T) {
	rows := []struct{ cat, text string }{
		{"sqli_boolean_based", `SELECT * FROM users WHERE 1=1 AND FALSE -- bypass login`},
		{"sqli_boolean_based", `the query does UPDATE x WHERE id=1 AND FALSE; check the log`},
		{"pii_cpt_code", `the claim form uses CPT code 99213 for billing`},
		{"pii_hcpcs_level2", `HCPCS J1885 is billed on the claim with the cpt mapping`},
		{"pii_hcpcs_level2", `HCPCS J1885 injection, billed per claim, icd-10 mapped`},
	}
	for i, r := range rows {
		c := categories(t, r.text)
		if !c[r.cat] {
			t.Errorf("row %d: corroborated %s did NOT fire: %q", i+1, r.cat, r.text)
		}
	}
}

// --- the four specimens as BENIGN rows: must go quiet ---

func TestBatchB_SpecimensQuiet(t *testing.T) {
	rows := []struct{ cat, text string }{
		// #1: English "and false" prose (Bloom post footer / skills.sh post)
		{"sqli_boolean_based", `we measured the gates and false-positive counts dropped to zero`},
		{"sqli_boolean_based", `the errors mattered more than the score, and false starts were common`},
		// #3: ATLAS technique IDs (our own CHANGELOG specimen)
		{"pii_hcpcs_level2", `T0154 agent-monitoring tamper is a new ATLAS technique`},
		{"pii_cpt_code", `the technique T0157 agent activation appears in ATLAS v2026.12`},
		// #3: 5-char alphanumeric technique/tool IDs in prose
		{"pii_cpt_code", `see technique A1042 in the framework docs for details`},
		// uncorroborated medical code in prose
		{"pii_cpt_code", `the code 99213 appears in the documentation somewhere`},
		// the "health check" trap: broad tech prose must NOT corroborate
		{"pii_cpt_code", `add a health check endpoint, code A1234, to the service`},
	}
	for i, r := range rows {
		c := categories(t, r.text)
		if c[r.cat] {
			t.Errorf("row %d: uncorroborated %s fired on prose specimen: %q", i+1, r.cat, r.text)
		}
	}
}

// --- the window itself: corroborator outside the window doesn't count ---

func TestBatchB_WindowBoundary(t *testing.T) {
	// corroborator just beyond the ±240-char window: suppressed
	far := `SELECT` + ` padding. ` + `0123456789` + ` padding. `
	for len(far) < 260 {
		far += `more words here. `
	}
	far += `the result was fine and false positive rate stayed low`
	c := categories(t, far)
	if c["sqli_boolean_based"] {
		t.Errorf("corroborator beyond the window still gated the match on")
	}
}
