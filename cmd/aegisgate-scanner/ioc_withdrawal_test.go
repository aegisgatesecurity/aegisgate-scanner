package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 5, Christian finding 1 — the signed-withdrawal surface: mint, verify,
// tamper, unsigned, and the class-confusion refusal (a withdrawal-marked
// record cannot pass as a bundle attestation).
func withdrawalRig(t *testing.T) (dir, edKey, pqKey, edPub, pqPub string) {
	t.Helper()
	dir = t.TempDir()
	out := runCaptureStdout(t, func() int { return runIocKeygen(nil) })
	fields := strings.Split(out, "\n")
	var edPriv, edPubB64, pqPriv, pqPubB64 string
	for i, l := range fields {
		switch {
		case strings.Contains(l, "CLASSICAL PRIVATE KEY"):
			edPriv = fields[i+1]
		case strings.Contains(l, "CLASSICAL PUBLIC KEY"):
			edPubB64 = fields[i+1]
		case strings.Contains(l, "POST-QUANTUM PRIVATE KEY"):
			pqPriv = fields[i+1]
		case strings.Contains(l, "POST-QUANTUM PUBLIC KEY"):
			pqPubB64 = fields[i+1]
		}
	}
	if edPriv == "" || edPubB64 == "" || pqPriv == "" || pqPubB64 == "" {
		t.Fatal("keygen output did not carry all four key lines")
	}
	edKey = filepath.Join(dir, "ed.key")
	pqKey = filepath.Join(dir, "pq.key")
	edPub = filepath.Join(dir, "ed.pub")
	pqPub = filepath.Join(dir, "pq.pub")
	for p, content := range map[string]string{
		edKey: edPriv, pqKey: pqPriv, edPub: edPubB64, pqPub: pqPubB64,
	} {
		if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return
}

func TestWithdrawalMintAndVerifyRoundTrip(t *testing.T) {
	_, edKey, pqKey, edPub, pqPub := withdrawalRig(t)
	outDir := t.TempDir()
	if rc := iocAttestQuiet(t, []string{outDir, edKey, pqKey, "--withdrawal", "--instance", "t-w", "--seq", "7", "--adjudicator", "tester", "--reason", "round 5 test"}); rc != 0 {
		t.Fatalf("withdrawal mint rc = %d, want 0", rc)
	}
	rec := filepath.Join(outDir, "t-w.json")
	if _, err := os.Stat(rec); err != nil {
		t.Fatal("withdrawal record not written")
	}
	if rc := iocVerifyQuiet(t, []string{rec, "--pubkey", edPub, "--pq-pubkey", pqPub}); rc != 0 {
		t.Errorf("withdrawal verify rc = %d, want 0", rc)
	}
	// unsigned / mint-missing flags are usage errors
	if rc := iocAttestQuiet(t, []string{outDir, edKey, pqKey, "--withdrawal", "--instance", "t-w2", "--adjudicator", "tester"}); rc != 2 {
		t.Errorf("withdrawal without seq/reason rc = %d, want 2", rc)
	}
}

func TestWithdrawalTamperRefused(t *testing.T) {
	_, edKey, pqKey, edPub, pqPub := withdrawalRig(t)
	outDir := t.TempDir()
	if rc := iocAttestQuiet(t, []string{outDir, edKey, pqKey, "--withdrawal", "--instance", "t-w", "--seq", "7", "--adjudicator", "tester", "--reason", "before"}); rc != 0 {
		t.Fatalf("mint rc = %d", rc)
	}
	rec := filepath.Join(outDir, "t-w.json")
	if err := os.WriteFile(rec, []byte(strings.Replace(string(mustRead(t, rec)), "before", "after", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{rec, "--pubkey", edPub, "--pq-pubkey", pqPub}); rc != 1 {
		t.Errorf("tampered withdrawal verify rc = %d, want 1", rc)
	}
}

func TestWithdrawalMarkerCannotRideBundlePath(t *testing.T) {
	// A withdrawal-marked record handed to ioc-verify as a BUNDLE DIR's
	// attestation must be refused (class confusion), and a bundle dir whose
	// attestation.json carries the marker fails the bundle path.
	_, bundle, edKey, pqKey := iocTestRig(t)
	_ = bundle
	outDir := t.TempDir()
	if rc := iocAttestQuiet(t, []string{outDir, edKey, pqKey, "--withdrawal", "--instance", "t-w", "--seq", "7", "--adjudicator", "tester", "--reason", "x"}); rc != 0 {
		t.Fatalf("mint rc = %d", rc)
	}
	// stage the withdrawal record as a bundle's attestation.json
	bd := t.TempDir()
	if err := os.WriteFile(filepath.Join(bd, "attestation.json"), mustRead(t, filepath.Join(outDir, "t-w.json")), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bd}); rc != 1 {
		t.Errorf("withdrawal-marked bundle rc = %d, want 1 (class confusion refused)", rc)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func runCaptureStdout(t *testing.T, fn func() int) string {
	t.Helper()
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = old
	buf := make([]byte, 65536)
	n, _ := r.Read(buf)
	return string(buf[:n])
}
