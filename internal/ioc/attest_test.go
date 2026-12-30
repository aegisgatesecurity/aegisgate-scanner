package ioc

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Adjudication attestation (spec-ioc-attestation.md, founder GO 2026-12-30).
// ATTACK rows: tampered CSV, swapped key, stale replay, non-canonical bytes,
// bundle swap — verification MUST fail closed on each. BENIGN rows: the
// correctly-attested bundle verifies; offline verification by construction.

func testAttestationFixture(t *testing.T) (Attestation, []byte, []byte) {
	t.Helper()
	att := Attestation{
		Version:     1,
		Instance:    "aegisgate-adjudicated-20261211-003",
		BundleID:    "abc123def456abc123def456abc123def456abc123def456abc123def456abcd",
		BundleSeq:   3,
		RuledAt:     "2026-12-11T23:59:00Z",
		Adjudicator: "Joshua Colvin",
		Counts:      RulingCounts{Approved: 391, Rejected: 11, ReviewTimeboxed: 2},
		Artifacts: map[string]string{
			"candidates": "1111111111111111111111111111111111111111111111111111111111111111",
			"auditTrail": "2222222222222222222222222222222222222222222222222222222222222222",
		},
	}
	// deterministic test keys (ed25519) — generated in-test, not founder keys
	priv, pub := GenerateTestKeyPair(t)
	return att, priv, pub
}

// GenerateTestKeyPair wraps GenerateKeyPair for tests (fails the test on error).
func GenerateTestKeyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("test keypair generation failed: %v", err)
	}
	return priv, pub
}

// 6+7 BENIGN: correctly attested bundle verifies, offline (no network in harness)
func TestAttestationVerifies(t *testing.T) {
	att, priv, pub := testAttestationFixture(t)
	canonical := CanonicalAttestation(att)
	sig := SignAttestation(canonical, priv)
	file := AttestationFile{Attestation: att, PublicKey: base64.StdEncoding.EncodeToString(pub), Signature: base64.StdEncoding.EncodeToString(sig)}
	if err := VerifyAttestation(file, att.BundleID, att.Artifacts, 2); err != nil {
		t.Fatalf("benign attestation failed verification: %v", err)
	}
	// full round-trip: marshal/unmarshal preserves verifiability
	b, _ := json.Marshal(file)
	var file2 AttestationFile
	if err := json.Unmarshal(b, &file2); err != nil {
		t.Fatalf("marshal round-trip: %v", err)
	}
	if err := VerifyAttestation(file2, att.BundleID, att.Artifacts, 2); err != nil {
		t.Fatalf("round-tripped attestation failed: %v", err)
	}
}

// 1 ATTACK: tampered CSV — artifact hash mismatch must fail
func TestAttestationTamperedArtifact(t *testing.T) {
	att, priv, pub := testAttestationFixture(t)
	sig := SignAttestation(CanonicalAttestation(att), priv)
	file := AttestationFile{Attestation: att, PublicKey: base64.StdEncoding.EncodeToString(pub), Signature: base64.StdEncoding.EncodeToString(sig)}
	tampered := map[string]string{
		"candidates": "3333333333333333333333333333333333333333333333333333333333333333", // edited post-signing
		"auditTrail": att.Artifacts["auditTrail"],
	}
	if err := VerifyAttestation(file, att.BundleID, tampered, 2); err == nil {
		t.Fatal("tampered artifact hash passed verification")
	}
}

// 2 ATTACK: swapped key — re-signed by an impostor key must fail against committed trust root
func TestAttestationSwappedKey(t *testing.T) {
	att, _, committedPub := testAttestationFixture(t)
	attackerPriv, attackerPub := GenerateTestKeyPair(t)
	sig := SignAttestation(CanonicalAttestation(att), attackerPriv)
	// attacker presents THEIR pubkey; verification must use the committed root
	file := AttestationFile{Attestation: att, PublicKey: base64.StdEncoding.EncodeToString(attackerPub), Signature: base64.StdEncoding.EncodeToString(sig)}
	if err := VerifyAttestationWithRoot(file, committedPub, nil, att.BundleID, att.Artifacts, 2); err == nil {
		t.Fatal("attestation signed by impostor key passed against committed trust root")
	}
}

// 3 ATTACK: stale replay — seq below highest-seen must fail
func TestAttestationStaleReplay(t *testing.T) {
	att, priv, pub := testAttestationFixture(t)
	sig := SignAttestation(CanonicalAttestation(att), priv)
	file := AttestationFile{Attestation: att, PublicKey: base64.StdEncoding.EncodeToString(pub), Signature: base64.StdEncoding.EncodeToString(sig)}
	if err := VerifyAttestation(file, att.BundleID, att.Artifacts, 3); err == nil {
		t.Fatal("stale replay (seq 3 <= highest-seen 3) passed verification")
	}
}

// 4 ATTACK: non-canonical bytes — whitespace-injected signature payload must fail
func TestAttestationNonCanonical(t *testing.T) {
	att, priv, pub := testAttestationFixture(t)
	// sign over NON-canonical bytes (whitespace-injected JSON)
	raw, _ := json.MarshalIndent(att, "", "  ")
	sig := SignAttestation(raw, priv)
	file := AttestationFile{Attestation: att, PublicKey: base64.StdEncoding.EncodeToString(pub), Signature: base64.StdEncoding.EncodeToString(sig)}
	if err := VerifyAttestation(file, att.BundleID, att.Artifacts, 2); err == nil {
		t.Fatal("non-canonical (indented) signature payload passed verification")
	}
}

// 5 ATTACK: bundle swap — attestation for instance A presented against bundle B
func TestAttestationBundleSwap(t *testing.T) {
	att, priv, pub := testAttestationFixture(t)
	sig := SignAttestation(CanonicalAttestation(att), priv)
	file := AttestationFile{Attestation: att, PublicKey: base64.StdEncoding.EncodeToString(pub), Signature: base64.StdEncoding.EncodeToString(sig)}
	otherBundle := "fff000fff000fff000fff000fff000fff000fff000fff000fff000fff000fff0"
	if err := VerifyAttestation(file, otherBundle, att.Artifacts, 2); err == nil {
		t.Fatal("attestation for bundle A passed against bundle B")
	}
}

// helper: write temp dir fixture (for the CLI verify path test once wired)
func writeAttestFixture(t *testing.T, file AttestationFile) string {
	t.Helper()
	dir := t.TempDir()
	b, _ := json.Marshal(file)
	p := filepath.Join(dir, "attestation.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// 8 BENIGN (day-one dual): dual-signed attestation passes the STRICT path
func TestAttestationDualSignVerifiesStrict(t *testing.T) {
	att, edPriv, edPub := testAttestationFixture(t)
	pqPriv, err := GenerateKeyPairPQ()
	if err != nil {
		t.Fatalf("pq keygen: %v", err)
	}
	edSig, pqSig, err := SignDualAttestation(CanonicalAttestation(att), edPriv, pqPriv)
	if err != nil {
		t.Fatalf("dual sign: %v", err)
	}
	pqPub := pqPriv.PublicKey()
	file := AttestationFile{
		Attestation: att,
		PublicKey:   base64.StdEncoding.EncodeToString(edPub),
		Signature:   base64.StdEncoding.EncodeToString(edSig),
		PqPublicKey: base64.StdEncoding.EncodeToString(pqPub.Bytes()),
		PqSignature: base64.StdEncoding.EncodeToString(pqSig),
	}
	if err := VerifyAttestationWithRoot(file, edPub, pqPub.Bytes(), att.BundleID, att.Artifacts, 2); err != nil {
		t.Fatalf("dual-signed attestation failed strict verification: %v", err)
	}
	// a present-but-corrupted PQ arm must fail even on the lenient path
	bad := file
	corrupt := append([]byte{}, pqSig...)
	corrupt[0] ^= 0xFF
	bad.PqSignature = base64.StdEncoding.EncodeToString(corrupt)
	if err := VerifyAttestation(bad, att.BundleID, att.Artifacts, 2); err == nil {
		t.Fatal("corrupted ML-DSA-65 signature passed verification")
	}
	// missing PQ arm on the strict path must fail (day-one dual doctrine)
	missing := file
	missing.PqPublicKey = ""
	missing.PqSignature = ""
	if err := VerifyAttestationWithRoot(missing, edPub, pqPub.Bytes(), att.BundleID, att.Artifacts, 2); err == nil {
		t.Fatal("classical-only attestation passed strict verification (PQ required)")
	}
}

// ATTACK (Christian's review #2): PQ key swap — the strict path pins the
// committed ML-DSA key; an attestation carrying a stranger's PQ key (with a
// VALID signature over that stranger's key) must be refused.
func TestAttestationPqKeySwapRefused(t *testing.T) {
	att, priv, edPub := testAttestationFixture(t)
	pqSeed := make([]byte, 32)
	for i := range pqSeed {
		pqSeed[i] = byte(i)
	}
	pqPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pqSeed)
	if err != nil {
		t.Fatal(err)
	}
	canonical := CanonicalAttestation(att)
	edSig := SignAttestation(canonical, priv)
	_, pqSig, err := SignDualAttestation(canonical, priv, pqPriv)
	if err != nil {
		t.Fatal(err)
	}
	// stranger's PQ keypair, validly signed by itself
	strangerSeed := make([]byte, 32)
	for i := range strangerSeed {
		strangerSeed[i] = byte(255 - i)
	}
	strangerPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), strangerSeed)
	if err != nil {
		t.Fatal(err)
	}
	_, strangerSig, err := SignDualAttestation(canonical, priv, strangerPriv)
	if err != nil {
		t.Fatal(err)
	}
	file := AttestationFile{
		Attestation: att,
		PublicKey:   base64.StdEncoding.EncodeToString(edPub),
		Signature:   base64.StdEncoding.EncodeToString(edSig),
		// the PQ arm is VALID against the embedded (stranger) key — the whole
		// attack is that the old verifier trusted the embedded key
		PqPublicKey: base64.StdEncoding.EncodeToString(strangerPriv.PublicKey().Bytes()),
		PqSignature: base64.StdEncoding.EncodeToString(strangerSig),
	}
	if err := VerifyAttestationWithRoot(file, ed25519.PublicKey(edPub), pqPriv.PublicKey().Bytes(), att.BundleID, att.Artifacts, 0); err == nil {
		t.Fatal("attestation with swapped (unpinned) PQ key passed strict verification")
	}
	// and the genuine PQ key must still pass
	good := file
	good.PqPublicKey = base64.StdEncoding.EncodeToString(pqPriv.PublicKey().Bytes())
	good.PqSignature = base64.StdEncoding.EncodeToString(pqSig)
	if err := VerifyAttestationWithRoot(good, ed25519.PublicKey(edPub), pqPriv.PublicKey().Bytes(), att.BundleID, att.Artifacts, 0); err != nil {
		t.Fatalf("genuine dual-signed attestation failed pinned strict verification: %v", err)
	}
}
