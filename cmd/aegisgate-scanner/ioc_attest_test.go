package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-scanner/internal/ioc"
)

// helper: temp dir with a dual keypair (base64 files) and a tiny bundle dir.
func iocTestRig(t *testing.T) (dir, bundle, edKey, pqKey string) {
	t.Helper()
	dir = t.TempDir()
	ed, _, err := ioc.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pqSeedB := make([]byte, 32)
	if _, err := rand.Read(pqSeedB); err != nil {
		t.Fatal(err)
	}
	edKey = filepath.Join(dir, "ed.key")
	pqKey = filepath.Join(dir, "pq.key")
	if err := os.WriteFile(edKey, []byte(base64.StdEncoding.EncodeToString(ed)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pqKey, []byte(base64.StdEncoding.EncodeToString(pqSeedB)), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle = filepath.Join(dir, "bundle")
	if err := os.MkdirAll(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "audit.csv"), []byte("rule,verdict\nr1,approved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, bundle, edKey, pqKey
}

// iocAttestQuiet attests with stdout swallowed (the pre-sign display is loud).
func iocAttestQuiet(t *testing.T, args []string) int {
	t.Helper()
	old := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w
	rc := runIocAttest(args)
	os.Stdout = old
	w.Close()
	return rc
}

// iocVerifyQuiet verifies with stdout swallowed.
func iocVerifyQuiet(t *testing.T, args []string) int {
	t.Helper()
	old := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w
	rc := runIocVerify(args)
	os.Stdout = old
	w.Close()
	return rc
}

func TestIocKeygenRuns(t *testing.T) {
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	rc := runIocKeygen(nil)
	os.Stdout = old
	w.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	if rc != 0 {
		t.Fatalf("keygen rc = %d, want 0", rc)
	}
	out := buf.String()
	for _, want := range []string{"CLASSICAL PRIVATE KEY", "CLASSICAL PUBLIC KEY", "POST-QUANTUM PRIVATE KEY", "POST-QUANTUM PUBLIC KEY"} {
		if !strings.Contains(out, want) {
			t.Errorf("keygen output missing %q", want)
		}
	}
}

// person-binding hardening: the adjudicator's name is never defaulted.
func TestIocAttestRequiresAdjudicator(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if rc := runIocAttest([]string{bundle, edKey, pqKey, "--instance", "t", "--seq", "1"}); rc != 2 {
		t.Errorf("attest without --adjudicator rc = %d, want 2", rc)
	}
}

func TestIocAttestVerifyRoundTrip(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-rt", "--seq", "1", "--adjudicator", "tester"}); rc != 0 {
		t.Fatalf("attest rc = %d, want 0", rc)
	}
	if _, err := os.Stat(filepath.Join(bundle, "attestation.json")); err != nil {
		t.Fatal("attestation.json not written")
	}
	// no --pubkey: verify falls back to the repo keys dir, which does not
	// resolve from the test CWD — must refuse, never accept the bundle's word
	if rc := iocVerifyQuiet(t, []string{bundle}); rc != 1 {
		t.Fatalf("verify with no reachable committed key rc = %d, want 1", rc)
	}
}

func TestIocAttestUsageErrors(t *testing.T) {
	if rc := runIocAttest(nil); rc != 2 {
		t.Errorf("attest nil args rc = %d, want 2", rc)
	}
	if rc := runIocAttest([]string{"only-one"}); rc != 2 {
		t.Errorf("attest 1 arg rc = %d, want 2", rc)
	}
	if rc := runIocVerify(nil); rc != 2 {
		t.Errorf("verify nil args rc = %d, want 2", rc)
	}
}

func TestIocAttestBadKeyFile(t *testing.T) {
	_, bundle, _, pqKey := iocTestRig(t)
	bad := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(bad, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, bad, pqKey, "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest with malformed key rc = %d, want 1", rc)
	}
}

func TestIocAttestPublishedFlagsParse(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	pub := filepath.Join(t.TempDir(), "approved.csv")
	if err := os.WriteFile(pub, []byte("rule,verdict\nr1,approved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-pub", "--seq", "1", "--adjudicator", "tester",
		"--published-approved", pub, "--published-rejected", pub}); rc != 0 {
		t.Fatalf("attest with published flags rc = %d, want 0", rc)
	}
	var att struct {
		Attestation struct {
			Published *ioc.PublishedFile `json:"publishedFile"`
		} `json:"attestation"`
	}
	raw, err := os.ReadFile(filepath.Join(bundle, "attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &att); err != nil {
		t.Fatal(err)
	}
	if att.Attestation.Published == nil {
		t.Fatal("publishedFile block missing from attestation")
	}
	if att.Attestation.Published.Approved.Count != 1 {
		t.Errorf("approved count = %d, want 1", att.Attestation.Published.Approved.Count)
	}
}

func TestIocDispatcher(t *testing.T) {
	if rc := runIocAttestation(nil); rc != 2 {
		t.Errorf("dispatcher nil args rc = %d, want 2", rc)
	}
	if rc := runIocAttestation([]string{"ioc-nonsense"}); rc != 2 {
		t.Errorf("dispatcher unknown subcommand rc = %d, want 2", rc)
	}
	if rc := runIocAttestation([]string{"ioc-verify"}); rc != 2 {
		t.Errorf("dispatcher verify no-args rc = %d, want 2", rc)
	}
}

// iocVerifiedBundle: attests with test keys; returns the bundle dir and the
// --pubkey/--pq-pubkey flag args pinning those exact keys (trust root comes
// from the flag, never the bundle — the v0.15.12 doctrine).
func iocVerifiedBundle(t *testing.T) (string, []string) {
	t.Helper()
	_, bundle, edKey, pqKey := iocTestRig(t)
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-v", "--seq", "1", "--adjudicator", "tester"}); rc != 0 {
		t.Fatalf("attest rc = %d, want 0", rc)
	}
	edRaw, err := os.ReadFile(edKey)
	if err != nil {
		t.Fatal(err)
	}
	full, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(edRaw)))
	if err != nil {
		t.Fatal(err)
	}
	edPubFile := filepath.Join(t.TempDir(), "pub.txt")
	if err := os.WriteFile(edPubFile, []byte(base64.StdEncoding.EncodeToString(full[32:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pqRaw, err := os.ReadFile(pqKey)
	if err != nil {
		t.Fatal(err)
	}
	pqSeed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pqRaw)))
	if err != nil {
		t.Fatal(err)
	}
	pqPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pqSeed)
	if err != nil {
		t.Fatal(err)
	}
	pqPubFile := filepath.Join(t.TempDir(), "pq-pub.txt")
	if err := os.WriteFile(pqPubFile, []byte(base64.StdEncoding.EncodeToString(pqPriv.PublicKey().Bytes())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return bundle, []string{"--pubkey", edPubFile, "--pq-pubkey", pqPubFile}
}

func TestIocVerifySuccess(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 0 {
		t.Errorf("verify success rc = %d, want 0", rc)
	}
}

// ATTACK (Christian's finding #1): a bundle carrying its OWN trust root must
// NOT verify. The key comes from the repo keys dir or the explicit flag —
// never the folder being verified.
func TestIocVerifyTrustRootInjectionRefused(t *testing.T) {
	bundle, _ := iocVerifiedBundle(t)
	attackerDir := t.TempDir()
	aEd, _, err := ioc.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	aSeed := make([]byte, 32)
	if _, err := rand.Read(aSeed); err != nil {
		t.Fatal(err)
	}
	aEdKey := filepath.Join(attackerDir, "ed.key")
	aPqKey := filepath.Join(attackerDir, "pq.key")
	if err := os.WriteFile(aEdKey, []byte(base64.StdEncoding.EncodeToString(aEd)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(aPqKey, []byte(base64.StdEncoding.EncodeToString(aSeed)), 0o600); err != nil {
		t.Fatal(err)
	}
	// attacker re-attests the same bundle with their own keys
	if rc := iocAttestQuiet(t, []string{bundle, aEdKey, aPqKey, "--instance", "t-v", "--seq", "1", "--adjudicator", "Joshua Colvin"}); rc != 0 {
		t.Fatalf("attacker re-attest rc = %d, want 0", rc)
	}
	// and drops their public key INTO the bundle — the old verifier took it
	if err := os.WriteFile(filepath.Join(bundle, "adjudication-pubkey.txt"),
		[]byte(base64.StdEncoding.EncodeToString(aEd[32:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle}); rc != 1 {
		t.Fatalf("bundle-local trust root accepted, rc = %d, want 1", rc)
	}
}

// ATTACK (Christian's finding #3): deleting a signed file must fail
// verification — the recomputed bundle anchor changes.
func TestIocVerifyDeletedFileRefused(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	if err := os.Remove(filepath.Join(bundle, "audit.csv")); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Fatalf("verify with deleted signed file rc = %d, want 1", rc)
	}
}

// ATTACK (finding #3, other direction): an added unsigned file must fail too.
func TestIocVerifyAddedFileRefused(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	if err := os.WriteFile(filepath.Join(bundle, "smuggled.csv"), []byte("rule,verdict\nx,approved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Fatalf("verify with unsigned added file rc = %d, want 1", rc)
	}
}

func TestIocVerifyTampered(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	attPath := filepath.Join(bundle, "attestation.json")
	raw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(attPath, bytes.Replace(raw, []byte("tester"), []byte("tampered"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Errorf("verify tampered rc = %d, want 1", rc)
	}
}

func TestIocVerifyMissingAttestation(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	if err := os.Remove(filepath.Join(bundle, "attestation.json")); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Errorf("verify missing attestation rc = %d, want 1", rc)
	}
}

// ATTACK (Christian's finding #6): unknown fields in attestation.json are
// refused, not silently ignored.
func TestIocVerifyUnknownFieldRefused(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	attPath := filepath.Join(bundle, "attestation.json")
	raw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	injected := bytes.Replace(raw, []byte("{\n  \"attestation\""), []byte("{\n  \"attackerNote\": \"ignored?\",\n  \"attestation\""), 1)
	if bytes.Equal(injected, raw) {
		t.Fatal("injection anchor not found")
	}
	if err := os.WriteFile(attPath, injected, 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Errorf("verify with unknown field rc = %d, want 1", rc)
	}
}

// ATTACK (replay floor, Christian's finding #4): the second verification of the
// same folder must NOT fail because of ledger files — highest-seq.txt is
// excluded from the artifact set (gitignored state must not be trust state).
func TestIocVerifyTwiceIdempotent(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	// an old-style local ledger in the folder must not break verification
	if err := os.WriteFile(filepath.Join(bundle, "highest-seq.txt"), []byte("99"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 0 {
		t.Fatalf("verify with local ledger present rc = %d, want 0", rc)
	}
}

func TestIocAttestMissingBundle(t *testing.T) {
	_, _, edKey, pqKey := iocTestRig(t)
	if rc := iocAttestQuiet(t, []string{filepath.Join(t.TempDir(), "no-such-dir"), edKey, pqKey, "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest missing bundle rc = %d, want 1", rc)
	}
}

func TestIocAttestFlagNeedsValue(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	base := []string{bundle, edKey, pqKey}
	for _, flag := range []string{"--instance", "--seq", "--adjudicator", "--published-approved", "--published-rejected", "--published-timeboxed", "--published-bundle"} {
		if rc := runIocAttest(append(base, flag)); rc != 2 {
			t.Errorf("attest %s without value rc = %d, want 2", flag, rc)
		}
	}
}

func TestIocAttestAllPublishedFlags(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	pub := filepath.Join(t.TempDir(), "pub.csv")
	if err := os.WriteFile(pub, []byte("rule,verdict\nr1,approved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// the published bundle artifact: earlier batches included
	pb := filepath.Join(t.TempDir(), "published.json")
	if err := os.WriteFile(pb, []byte(`{"attestations":[{"id":"a1"},{"id":"a2"},{"id":"a3"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-all", "--seq", "1", "--adjudicator", "tester",
		"--published-approved", pub, "--published-rejected", pub, "--published-timeboxed", pub, "--published-bundle", pb})
	if rc != 0 {
		t.Fatalf("attest all-published rc = %d, want 0", rc)
	}
	raw, err := os.ReadFile(filepath.Join(bundle, "attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var att struct {
		Attestation struct {
			Published *ioc.PublishedFile `json:"publishedFile"`
		} `json:"attestation"`
	}
	if err := json.Unmarshal(raw, &att); err != nil {
		t.Fatal(err)
	}
	p := att.Attestation.Published
	if p == nil || p.Approved.Count != 1 || p.Rejected.Count != 1 || p.Timeboxed.Count != 1 || p.Entries != 3 {
		t.Fatalf("published block wrong: %+v", p)
	}
	if p.Bundle == nil || p.Bundle.Count != 3 {
		t.Fatalf("published bundle anchor wrong: %+v", p.Bundle)
	}
}

// Christian's finding #5: rows, not lines — a quoted multi-line field is ONE row.
func TestCsvRowsQuotedMultiline(t *testing.T) {
	f := filepath.Join(t.TempDir(), "m.csv")
	content := "rule,verdict\nr1,\"approved\nwith a wrapped note\"\nr2,rejected\n"
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, err := csvRows(f)
	if err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("csvRows = %d, want 2 (quoted multiline is one row)", rows)
	}
}

// Christian's finding #5: batch counts are computed from the bundle's
// category CSVs — never signed as zero.
func TestIocAttestCountsComputedFromCsv(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "approved.csv"), []byte("rule,verdict\nr1,approved\nr2,approved\nr3,approved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "rejected.csv"), []byte("rule,verdict\nr4,rejected\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "review-timeboxed.csv"), []byte("rule,verdict\nr5,review\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-c", "--seq", "1", "--adjudicator", "tester"}); rc != 0 {
		t.Fatalf("attest rc = %d, want 0", rc)
	}
	raw, err := os.ReadFile(filepath.Join(bundle, "attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var att struct {
		Attestation struct {
			Counts ioc.RulingCounts `json:"counts"`
		} `json:"attestation"`
	}
	if err := json.Unmarshal(raw, &att); err != nil {
		t.Fatal(err)
	}
	c := att.Attestation.Counts
	if c.Approved != 3 || c.Rejected != 1 || c.ReviewTimeboxed != 1 {
		t.Fatalf("counts = %+v, want approved 3, rejected 1, timeboxed 1", c)
	}
}

func TestIocAttestPublishedFileMissing(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester", "--published-approved", filepath.Join(t.TempDir(), "gone.csv")}); rc != 1 {
		t.Errorf("attest missing published file rc = %d, want 1", rc)
	}
}

func TestIocAttestUnreadableKeyFile(t *testing.T) {
	_, bundle, _, pqKey := iocTestRig(t)
	if rc := iocAttestQuiet(t, []string{bundle, filepath.Join(t.TempDir(), "no-key"), pqKey, "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest unreadable key rc = %d, want 1", rc)
	}
}

func TestIocAttestBundleWithSubdir(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if err := os.MkdirAll(filepath.Join(bundle, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"z-last.csv", "a-first.csv"} {
		if err := os.WriteFile(filepath.Join(bundle, n), []byte("rule,verdict\nr,approved\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-sub", "--seq", "1", "--adjudicator", "tester"}); rc != 0 {
		t.Fatalf("attest with subdir rc = %d, want 0", rc)
	}
}

func TestSortStrings(t *testing.T) {
	in := []string{"delta", "alpha", "charlie", "bravo"}
	sortStrings(in)
	want := []string{"alpha", "bravo", "charlie", "delta"}
	for i := range want {
		if in[i] != want[i] {
			t.Fatalf("sortStrings = %v, want %v", in, want)
		}
	}
}

func TestIocDispatcherHappyPaths(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if rc := runIocAttestation([]string{"ioc-keygen"}); rc != 0 {
		t.Errorf("dispatch keygen rc = %d, want 0", rc)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-d", "--seq", "1", "--adjudicator", "tester"}); rc != 0 {
		t.Errorf("dispatch attest rc = %d, want 0", rc)
	}
	if rc := runIocAttestation([]string{"ioc-verify", bundle}); rc != 1 {
		t.Errorf("dispatch verify (no reachable key) rc = %d, want 1", rc)
	}
}

func TestIocAttestPublishedFileIsDirectory(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	dirAsFile := filepath.Join(t.TempDir(), "not-a-file")
	if err := os.MkdirAll(dirAsFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester", "--published-approved", dirAsFile}); rc != 1 {
		t.Errorf("attest published-as-dir rc = %d, want 1", rc)
	}
}

func TestIocVerifyMalformedAttestation(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle}); rc != 1 {
		t.Errorf("verify malformed json rc = %d, want 1", rc)
	}
}

func TestIocVerifyMalformedPubkey(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte(`{"attestation":{"v":1,"bundleId":"x","instance":"i","bundleSeq":1,"ruledAt":"2026-12-30T00:00:00Z","adjudicator":"a","counts":{},"artifacts":{},"publicKey":"AAAA","pqPublicKey":""},"signatures":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad-pub.txt")
	if err := os.WriteFile(bad, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	// single-flag (even malformed) is a usage refusal under both-or-neither
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", bad}); rc != 2 {
		t.Errorf("verify malformed pubkey rc = %d, want 2", rc)
	}
}

// strict decode: a malformed --pubkey flag file must never verify.
func TestIocVerifyFlagPubkeyRequiredValid(t *testing.T) {
	bundle, _ := iocVerifiedBundle(t)
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey"}); rc != 2 {
		t.Errorf("verify --pubkey without value rc = %d, want 2", rc)
	}
}

// a malformed category CSV in the bundle must refuse to attest (never sign a
// count we cannot compute).
func TestIocAttestMalformedCategoryCsvRefused(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "approved.csv"), []byte("rule,verdict\n\"unterminated,quote\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-m", "--seq", "1", "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest with malformed category CSV rc = %d, want 1", rc)
	}
}

// a malformed published CSV must refuse too.
func TestIocAttestMalformedPublishedCsvRefused(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	bad := filepath.Join(t.TempDir(), "bad.csv")
	if err := os.WriteFile(bad, []byte("rule,verdict\n\"unterminated,quote\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-mp", "--seq", "1", "--adjudicator", "tester",
		"--published-approved", bad}); rc != 1 {
		t.Errorf("attest with malformed published CSV rc = %d, want 1", rc)
	}
}

// a published bundle that is not a valid attestation JSON must refuse.
func TestIocAttestMalformedPublishedBundleRefused(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-mb", "--seq", "1", "--adjudicator", "tester",
		"--published-bundle", bad}); rc != 1 {
		t.Errorf("attest with malformed published bundle rc = %d, want 1", rc)
	}
}

// an empty published bundle (zero attestations) must refuse.
func TestIocAttestEmptyPublishedBundleRefused(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"attestations":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-eb", "--seq", "1", "--adjudicator", "tester",
		"--published-bundle", empty}); rc != 1 {
		t.Errorf("attest with empty published bundle rc = %d, want 1", rc)
	}
}

func TestIocVerifyFlagEdgeCases(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte(`{"attestation":{"v":1,"bundleId":"x","instance":"i","bundleSeq":1,"ruledAt":"2026-12-30T00:00:00Z","adjudicator":"a","counts":{},"artifacts":{},"publicKey":"AAAA","pqPublicKey":""},"signatures":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// --pq-pubkey without a value
	if rc := iocVerifyQuiet(t, []string{bundle, "--pq-pubkey"}); rc != 2 {
		t.Errorf("verify --pq-pubkey without value rc = %d, want 2", rc)
	}
	// --pubkey pointing at a missing file
	// --pubkey alone is a usage refusal under both-or-neither
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", filepath.Join(t.TempDir(), "gone.txt")}); rc != 2 {
		t.Errorf("verify missing pubkey file rc = %d, want 2", rc)
	}
	// a valid ed pubkey but a missing PQ pubkey file
	goodEd := filepath.Join(t.TempDir(), "good.txt")
	if err := os.WriteFile(goodEd, []byte("xWKzZQT77ZfYrnAsKcxJW2OUXrcABT9Ds92wCzwmIJc="), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", goodEd, "--pq-pubkey", filepath.Join(t.TempDir(), "gone.txt")}); rc != 1 {
		t.Errorf("verify missing PQ pubkey file rc = %d, want 1", rc)
	}
	// a malformed PQ pubkey file
	badPQ := filepath.Join(t.TempDir(), "bad-pq.txt")
	if err := os.WriteFile(badPQ, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", goodEd, "--pq-pubkey", badPQ}); rc != 1 {
		t.Errorf("verify malformed PQ pubkey rc = %d, want 1", rc)
	}
	// an unexpected positional after the bundle
	if rc := iocVerifyQuiet(t, []string{bundle, "extra"}); rc != 2 {
		t.Errorf("verify extra positional rc = %d, want 2", rc)
	}
}

func TestIocAttestPqKeyEdgeCases(t *testing.T) {
	_, bundle, edKey, _ := iocTestRig(t)
	// missing PQ key file
	if rc := iocAttestQuiet(t, []string{bundle, edKey, filepath.Join(t.TempDir(), "gone.key"), "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest missing PQ key rc = %d, want 1", rc)
	}
	// malformed base64 PQ key
	badPQ := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(badPQ, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, badPQ, "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest malformed PQ key rc = %d, want 1", rc)
	}
	// wrong-length PQ seed (valid base64, not 32 bytes)
	shortPQ := filepath.Join(t.TempDir(), "short.key")
	if err := os.WriteFile(shortPQ, []byte(base64.StdEncoding.EncodeToString([]byte("short"))), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, shortPQ, "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest short PQ seed rc = %d, want 1", rc)
	}
}

// malformed rejected/timeboxed category CSVs in the bundle must refuse.
func TestIocAttestMalformedSecondaryCategoryCsv(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "rejected.csv"), []byte("rule,verdict\n\"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest malformed rejected.csv rc = %d, want 1", rc)
	}
	if err := os.Remove(filepath.Join(bundle, "rejected.csv")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "review-timeboxed.csv"), []byte("rule,verdict\n\"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest malformed review-timeboxed.csv rc = %d, want 1", rc)
	}
}

// malformed published rejected/timeboxed CSVs must refuse.
func TestIocAttestMalformedSecondaryPublishedCsv(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	bad := filepath.Join(t.TempDir(), "bad.csv")
	if err := os.WriteFile(bad, []byte("rule,verdict\n\"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester", "--published-rejected", bad}); rc != 1 {
		t.Errorf("attest malformed published rejected rc = %d, want 1", rc)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester", "--published-timeboxed", bad}); rc != 1 {
		t.Errorf("attest malformed published timeboxed rc = %d, want 1", rc)
	}
}

// ATTACK (Christian review round 2, finding 6): a FORGED TREE carries its own
// internal/ioc/keys; verification run with CWD inside the forged tree must
// REFUSE — the trust root is the embedded key, never the working directory.
func TestIocVerifyForgedTreeTrustRootRefused(t *testing.T) {
	// build a genuinely valid attestation with attacker keys
	_, bundle, aEdKey, aPqKey := iocTestRig(t)
	if rc := iocAttestQuiet(t, []string{bundle, aEdKey, aPqKey, "--instance", "t-f", "--seq", "1", "--adjudicator", "Joshua Colvin"}); rc != 0 {
		t.Fatalf("attacker attest rc = %d, want 0", rc)
	}
	// forge the tree: attacker's keys placed in a tree-local internal/ioc/keys
	forged := t.TempDir()
	if err := os.MkdirAll(filepath.Join(forged, "internal/ioc/keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	aRaw, err := os.ReadFile(aEdKey)
	if err != nil {
		t.Fatal(err)
	}
	aFull, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(aRaw)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(forged, "internal/ioc/keys/adjudication-pubkey.txt"),
		[]byte(base64.StdEncoding.EncodeToString(aFull[32:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pqRaw, err := os.ReadFile(aPqKey)
	if err != nil {
		t.Fatal(err)
	}
	pqSeed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pqRaw)))
	if err != nil {
		t.Fatal(err)
	}
	pqPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pqSeed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(forged, "internal/ioc/keys/adjudication-pubkey-mldsa.txt"),
		[]byte(base64.StdEncoding.EncodeToString(pqPriv.PublicKey().Bytes())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// move the attested bundle INTO the forged tree, chdir there, verify with no flags
	if err := os.Rename(bundle, filepath.Join(forged, "bundle")); err != nil {
		t.Fatal(err)
	}
	old, _ := os.Getwd()
	if err := os.Chdir(forged); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(old) }()
	if rc := iocVerifyQuiet(t, []string{"bundle"}); rc == 0 {
		t.Fatalf("FORGED TREE ACCEPTED — the embedded trust root did not hold (verify returned success inside the forged tree)")
	}
}

// The embedded trust root must equal the committed key files byte for byte
// (both as decoded key bytes).
func TestEmbeddedTrustRootMatchesCommittedKeys(t *testing.T) {
	ed, pq := ioc.EmbeddedTrustRoot()
	if ed == nil || pq == nil {
		t.Fatal("embedded trust root failed to decode")
	}
	committedEd, err := base64.StdEncoding.DecodeString(trimKeyFileForTest(t, "internal/ioc/keys/adjudication-pubkey.txt"))
	if err != nil {
		t.Fatal(err)
	}
	committedPQ, err := base64.StdEncoding.DecodeString(trimKeyFileForTest(t, "internal/ioc/keys/adjudication-pubkey-mldsa.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(ed) != string(committedEd) {
		t.Fatal("embedded ed25519 key does not match the committed key file")
	}
	if string(pq) != string(committedPQ) {
		t.Fatal("embedded ML-DSA key does not match the committed key file")
	}
}

func trimKeyFileForTest(t *testing.T, path string) string {
	t.Helper()
	// resolve relative to the package dir, which sits at cmd/aegisgate-scanner
	abs := filepath.Join("..", "..", path)
	b, err := os.ReadFile(abs)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

// ATTACK (Christian review round 2): duplicate JSON fields must be refused
// (Go's decoder silently keeps the last occurrence).
func TestIocVerifyDuplicateFieldRefused(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	attPath := filepath.Join(bundle, "attestation.json")
	raw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	dup := bytes.Replace(raw, []byte("\"v\": 1"), []byte("\"v\": 1, \"v\": 2"), 1)
	if bytes.Equal(dup, raw) {
		t.Skip("anchor not present; attestation shape changed")
	}
	if err := os.WriteFile(attPath, dup, 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Fatalf("verify with duplicate field rc = %d, want 1", rc)
	}
}

// ATTACK: text after the JSON object must be refused.
func TestIocVerifyTrailingTextRefused(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	attPath := filepath.Join(bundle, "attestation.json")
	raw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(attPath, append(raw, []byte("\n// injected note")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Fatalf("verify with trailing text rc = %d, want 1", rc)
	}
}

// Coverage: the --pubkey error branches (unreadable file, malformed key).
func TestIocVerifyPubkeyFlagMalformedInputs(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte(`{"attestation":{"v":1,"bundleId":"x","instance":"i","bundleSeq":1,"ruledAt":"2026-12-31T00:00:00Z","adjudicator":"a","counts":{},"artifacts":{},"publicKey":"AAAA","pqPublicKey":""}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// --pubkey file missing
	// --pubkey alone: usage refusal (both-or-neither), even when malformed
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", filepath.Join(t.TempDir(), "gone.txt")}); rc != 2 {
		t.Errorf("missing --pubkey rc = %d, want 2", rc)
	}
	// --pubkey malformed base64
	bad := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(bad, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", bad}); rc != 2 {
		t.Errorf("malformed --pubkey rc = %d, want 2", rc)
	}
	// --pq-pubkey file missing (ed key provided and valid)
	good := filepath.Join(t.TempDir(), "good.txt")
	if err := os.WriteFile(good, []byte("xWKzZQT77ZfYrnAsKcxJW2OUXrcABT9Ds92wCzwmIJc="), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", good, "--pq-pubkey", filepath.Join(t.TempDir(), "gone.txt")}); rc != 1 {
		t.Errorf("missing --pq-pubkey rc = %d, want 1", rc)
	}
	// --pq-pubkey malformed base64
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", good, "--pq-pubkey", bad}); rc != 1 {
		t.Errorf("malformed --pq-pubkey rc = %d, want 1", rc)
	}
}

// Coverage: strict-JSON walker error branches — truncated object, non-object
// top level, and key-not-string paths all refuse.
func TestIocVerifyStrictJSONErrorPaths(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	attPath := filepath.Join(bundle, "attestation.json")
	// truncated object: walker hits EOF mid-nesting
	if err := os.WriteFile(attPath, []byte(`{"attestation": {"v": 1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle}); rc != 1 {
		t.Errorf("truncated object rc = %d, want 1", rc)
	}
	// non-object top level
	if err := os.WriteFile(attPath, []byte(`[1,2,3]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle}); rc != 1 {
		t.Errorf("array top-level rc = %d, want 1", rc)
	}
	// truncated after top-level close (walker expects end, gets EOF mid-value)
	if err := os.WriteFile(attPath, []byte(`{"a": {"b": [1, 2`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle}); rc != 1 {
		t.Errorf("truncated nested rc = %d, want 1", rc)
	}
}

// Coverage: the three published-category load error branches individually.
func TestIocAttestEachPublishedCategoryError(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	bad := filepath.Join(t.TempDir(), "bad.csv")
	if err := os.WriteFile(bad, []byte("rule,verdict\n\"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--published-approved", "--published-rejected", "--published-timeboxed"} {
		args := []string{bundle, edKey, pqKey, "--adjudicator", "tester", flag, bad}
		if rc := iocAttestQuiet(t, args); rc != 1 {
			t.Errorf("attest %s with malformed CSV rc = %d, want 1", flag, rc)
		}
	}
}

// Coverage: header-only CSV (zero rows) and the third-category error path.
func TestIocAttestHeaderOnlyAndThirdCategoryError(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	// header-only published approved: zero rows is a valid count
	empty := filepath.Join(t.TempDir(), "empty.csv")
	if err := os.WriteFile(empty, []byte("rule,verdict\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester", "--published-approved", empty}); rc != 0 {
		t.Errorf("attest header-only published rc = %d, want 0", rc)
	}
	// valid approved + rejected, malformed timeboxed: hits the timeboxed load error specifically
	good := filepath.Join(t.TempDir(), "good.csv")
	if err := os.WriteFile(good, []byte("rule,verdict\nr1,approved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad.csv")
	if err := os.WriteFile(bad, []byte("rule,verdict\n\"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester",
		"--published-approved", good, "--published-rejected", good, "--published-timeboxed", bad}); rc != 1 {
		t.Errorf("attest with malformed timeboxed rc = %d, want 1", rc)
	}
}

// ATTACK (nested level): a duplicate field INSIDE the nested attestation
// object must be refused — duplicates at any nesting level.
func TestIocVerifyNestedDuplicateFieldRefused(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	attPath := filepath.Join(bundle, "attestation.json")
	raw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	dup := bytes.Replace(raw, []byte(`"v": 1`), []byte(`"v": 1, "v": 2`), 1)
	if bytes.Equal(dup, raw) {
		t.Skip("anchor not present")
	}
	if err := os.WriteFile(attPath, dup, 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Fatalf("verify with nested duplicate field rc = %d, want 1", rc)
	}
}

// Coverage: the unhashable-artifact branch — a subdirectory name that
// collides with the category CSV path makes fileSHA256 fail.
func TestIocAttestUnhashableArtifact(t *testing.T) {
	// Christian, round 3: root reads through 0o000 — this test cannot fail
	// when run as root, so it skips rather than pass vacuously there.
	if os.Geteuid() == 0 {
		t.Skip("running as root: the 0o000 refusal cannot fail here")
	}

	_, bundle, edKey, pqKey := iocTestRig(t)
	// a subdirectory inside the bundle whose hash read fails (dirs fail ReadFile)
	if err := os.MkdirAll(filepath.Join(bundle, "adir"), 0o700); err != nil {
		t.Fatal(err)
	}
	// dirs are skipped by the walker; force a hash failure instead with an
	// unreadable regular file (permissions deny the owner read)
	locked := filepath.Join(bundle, "locked.csv")
	if err := os.WriteFile(locked, []byte("rule,verdict\nr,approved\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--adjudicator", "tester"}); rc != 1 {
		t.Errorf("attest with unreadable artifact rc = %d, want 1", rc)
	}
	_ = os.Chmod(locked, 0o600) // cleanup so TempDir removal works
}

// ATTACK (Christian round 3, finding 2): --pubkey WITHOUT --pq-pubkey must
// refuse (both flags or neither) — the half-override left the ML-DSA arm
// unpinned in v0.15.13.
func TestIocVerifyHalfFlagsRefused(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte(`{"attestation":{"v":1,"bundleId":"x","instance":"i","bundleSeq":1,"ruledAt":"2026-12-31T00:00:00Z","adjudicator":"a","counts":{},"artifacts":{},"publicKey":"AAAA","pqPublicKey":""}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(t.TempDir(), "pub.txt")
	if err := os.WriteFile(good, []byte("xWKzZQT77ZfYrnAsKcxJW2OUXrcABT9Ds92wCzwmIJc="), 0o600); err != nil {
		t.Fatal(err)
	}
	// ed only: must be a usage error, never an unpinned verify
	if rc := iocVerifyQuiet(t, []string{bundle, "--pubkey", good}); rc != 2 {
		t.Fatalf("--pubkey without --pq-pubkey rc = %d, want 2 (usage refusal — both or neither)", rc)
	}
	// pq only: same
	if rc := iocVerifyQuiet(t, []string{bundle, "--pq-pubkey", good}); rc != 2 {
		t.Fatalf("--pq-pubkey without --pubkey rc = %d, want 2", rc)
	}
}

// ATTACK (Christian round 3, finding 3): a fake lowercase "attestation" plus
// the real "Attestation" — one file, two truths (Go reads the real one,
// Python reads the fake one). Must be refused by the canonical re-encode
// check.
func TestIocVerifyCaseCollisionRefused(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	attPath := filepath.Join(bundle, "attestation.json")
	raw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	// prepend a fake lowercase key and rename the real one to "Attestation"
	// (Go case-insensitively takes the LAST match = the real record; Python
	// reads the fake one — one file, two truths).
	collided := bytes.Replace(raw, []byte("{\n  \"attestation\": {"), []byte("{\n  \"attestation\": {\"v\": 1, \"instance\": \"fake\", \"bundleSeq\": 99},\n  \"Attestation\": {"), 1)
	if bytes.Equal(collided, raw) {
		t.Skip("anchor not present")
	}
	if err := os.WriteFile(attPath, collided, 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
		t.Fatalf("verify with case-collision attestation rc = %d, want 1 (one file must not hold two truths)", rc)
	}
}

// ATTACK (round 3, finding 4): trailing text starting with } or ] — the
// More() gap. The canonical check must refuse it.
func TestIocVerifyTrailingDelimRefused(t *testing.T) {
	bundle, keyArgs := iocVerifiedBundle(t)
	attPath := filepath.Join(bundle, "attestation.json")
	raw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tail := range []string{"\n}", "\n]"} {
		if err := os.WriteFile(attPath, append(raw, []byte(tail)...), 0o600); err != nil {
			t.Fatal(err)
		}
		if rc := iocVerifyQuiet(t, append([]string{bundle}, keyArgs...)); rc != 1 {
			t.Fatalf("verify with trailing %q rc = %d, want 1", tail, rc)
		}
	}
}

// strictJSONCheck: a non-object top level (array) is refused by the
// canonical rule — and the strict decode refuses it first with a clean error.
func TestIocVerifyNonObjectAttestation(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte(`[{"attestation": {}}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := iocVerifyQuiet(t, []string{bundle}); rc != 1 {
		t.Fatalf("array attestation rc = %d, want 1", rc)
	}
}
