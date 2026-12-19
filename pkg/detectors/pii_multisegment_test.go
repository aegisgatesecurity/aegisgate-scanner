package detectors

import "testing"

// TestMultiSegmentIDContextGate (2026-12-19): the generic multi-segment
// uppercase-ID pattern (personal ID codes, e.g. SHERZ.790015.S9.027) fired
// on PUBLIC reference identifiers — 230 findings across our own org
// baselines, dominated by CVE/GO vulnerability IDs, SOC2/ISO control
// references, org doc-control numbers, crypto suite names, and model
// names. The gate excludes public namespaces and year-bearing
// doc-control shapes; personal ID codes still fire at High.
func TestMultiSegmentIDContextGate(t *testing.T) {
	// Fire: personal ID code shapes.
	for _, s := range []string{
		"patient SHERZ.790015.S9.027 admitted",
		"national ID: KPT-8872-AZ4",
		"license record XYZ9.2231.Q7",
		"employee code AB12-9CD4-EF5",
	} {
		if !hasRule(DetectMultiSegmentIDInFile("f.txt", s), "pii_id_multisegment") {
			t.Errorf("expected pii_id_multisegment for %q", s)
		}
	}
	// Quiet: the FP classes measured in the org census.
	for _, s := range []string{
		"fixed CVE-2026-12345 and CVE-2025-54135",
		"GO-2026-7051 (net/http)",
		"DLA-4867-1 security update",
		"enforces SOC2-CC7.2 and SOC2-C1.1",
		"AEGIS-2026-0001 — prompt injection advisory",
		"AG-ISO27001-SoA-2026-001 statement of applicability",
		"AG-ISMSPOL-2026-001 ISMS policy",
		"FBI IC3 FLASH-20261113-001",
		"protected with AES-256-GCM",
		"models like GPT-5.6 improve tool use",
		"licensed BSD-3-Clause",
		"RFC-2119 keywords",
		"MITRE technique T1602-002",
	} {
		if hasRule(DetectMultiSegmentIDInFile("f.txt", s), "pii_id_multisegment") {
			t.Errorf("FP: %q fired pii_id_multisegment", s)
		}
	}
	// Boundary: a public namespace prefix must not swallow a genuinely
	// personal ID shape in the same token space.
	if !hasRule(DetectMultiSegmentIDInFile("f.txt", "ID card reads SHRG-9923-871"), "pii_id_multisegment") {
		t.Error("expected fire for personal ID after the gate")
	}
}
