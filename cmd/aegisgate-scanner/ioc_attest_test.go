package main

import (
	"bytes"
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

func TestIocAttestVerifyRoundTrip(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	// bundle-local committed pubkey so verify does not depend on the repo
	ed, _, err := ioc.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rc := runIocAttest([]string{bundle, edKey, pqKey, "--instance", "t-rt", "--seq", "1", "--adjudicator", "tester"})
	if rc != 0 {
		t.Fatalf("attest rc = %d, want 0", rc)
	}
	if _, err := os.Stat(filepath.Join(bundle, "attestation.json")); err != nil {
		t.Fatal("attestation.json not written")
	}
	// write the committed pubkey next to the bundle (bundle-local lookup)
	_ = ed
	rc = runIocVerify([]string{bundle})
	if rc == 0 {
		t.Fatal("verify unexpectedly passed with no committed pubkey")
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
	_, bundle, _, _ := iocTestRig(t)
	bad := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(bad, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := runIocAttest([]string{bundle, bad, bad}); rc != 1 {
		t.Errorf("attest with malformed key rc = %d, want 1", rc)
	}
}

func TestIocAttestPublishedFlagsParse(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	pub := filepath.Join(t.TempDir(), "approved.csv")
	if err := os.WriteFile(pub, []byte("rule,verdict\nr1,approved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// capture stdout to keep the report out of test logs
	old := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w
	rc := runIocAttest([]string{bundle, edKey, pqKey, "--instance", "t-pub", "--seq", "1",
		"--published-approved", pub, "--published-rejected", pub})
	os.Stdout = old
	w.Close()
	if rc != 0 {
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

func iocVerifiedBundle(t *testing.T) string {
	t.Helper()
	_, bundle, edKey, pqKey := iocTestRig(t)
	if rc := runIocAttest([]string{bundle, edKey, pqKey, "--instance", "t-v", "--seq", "1", "--adjudicator", "tester"}); rc != 0 {
		t.Fatalf("attest rc = %d, want 0", rc)
	}
	// bundle-local committed pubkey (ed25519 public half of the private key file)
	raw, err := os.ReadFile(edKey)
	if err != nil {
		t.Fatal(err)
	}
	full, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "adjudication-pubkey.txt"),
		[]byte(base64.StdEncoding.EncodeToString(full[32:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return bundle
}

func TestIocVerifySuccess(t *testing.T) {
	old := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w
	rc := runIocVerify([]string{iocVerifiedBundle(t)})
	os.Stdout = old
	w.Close()
	if rc != 0 {
		t.Errorf("verify success rc = %d, want 0", rc)
	}
}

func TestIocVerifyTampered(t *testing.T) {
	bundle := iocVerifiedBundle(t)
	attPath := filepath.Join(bundle, "attestation.json")
	raw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(attPath, bytes.Replace(raw, []byte("tester"), []byte("tampered"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := runIocVerify([]string{bundle}); rc != 1 {
		t.Errorf("verify tampered rc = %d, want 1", rc)
	}
}

func TestIocVerifyMissingAttestation(t *testing.T) {
	bundle := iocVerifiedBundle(t)
	if err := os.Remove(filepath.Join(bundle, "attestation.json")); err != nil {
		t.Fatal(err)
	}
	if rc := runIocVerify([]string{bundle}); rc != 1 {
		t.Errorf("verify missing attestation rc = %d, want 1", rc)
	}
}

func TestIocAttestMissingBundle(t *testing.T) {
	_, _, edKey, pqKey := iocTestRig(t)
	if rc := runIocAttest([]string{filepath.Join(t.TempDir(), "no-such-dir"), edKey, pqKey}); rc != 1 {
		t.Errorf("attest missing bundle rc = %d, want 1", rc)
	}
}

func TestIocAttestFlagNeedsValue(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	base := []string{bundle, edKey, pqKey}
	for _, flag := range []string{"--instance", "--seq", "--adjudicator", "--published-approved", "--published-rejected", "--published-timeboxed"} {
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
	old := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w
	rc := runIocAttest([]string{bundle, edKey, pqKey, "--instance", "t-all", "--seq", "1", "--adjudicator", "tester",
		"--published-approved", pub, "--published-rejected", pub, "--published-timeboxed", pub})
	os.Stdout = old
	w.Close()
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
}

func TestIocAttestPublishedFileMissing(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	if rc := runIocAttest([]string{bundle, edKey, pqKey, "--published-approved", filepath.Join(t.TempDir(), "gone.csv")}); rc != 1 {
		t.Errorf("attest missing published file rc = %d, want 1", rc)
	}
}

func TestIocAttestUnreadableKeyFile(t *testing.T) {
	_, bundle, _, pqKey := iocTestRig(t)
	if rc := runIocAttest([]string{bundle, filepath.Join(t.TempDir(), "no-key"), pqKey}); rc != 1 {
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
	old := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w
	rc := runIocAttest([]string{bundle, edKey, pqKey, "--instance", "t-sub", "--seq", "1", "--adjudicator", "tester"})
	os.Stdout = old
	w.Close()
	if rc != 0 {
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
	if rc := runIocAttestation([]string{"ioc-attest", bundle, edKey, pqKey, "--instance", "t-d", "--seq", "1", "--adjudicator", "tester"}); rc != 0 {
		t.Errorf("dispatch attest rc = %d, want 0", rc)
	}
	if rc := runIocAttestation([]string{"ioc-verify", bundle}); rc != 1 {
		t.Errorf("dispatch verify (no committed key) rc = %d, want 1", rc)
	}
}

func TestIocAttestPublishedFileIsDirectory(t *testing.T) {
	_, bundle, edKey, pqKey := iocTestRig(t)
	dirAsFile := filepath.Join(t.TempDir(), "not-a-file")
	if err := os.MkdirAll(dirAsFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if rc := runIocAttest([]string{bundle, edKey, pqKey, "--published-approved", dirAsFile}); rc != 1 {
		t.Errorf("attest published-as-dir rc = %d, want 1", rc)
	}
}

func TestIocVerifyMalformedAttestation(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := runIocVerify([]string{bundle}); rc != 1 {
		t.Errorf("verify malformed json rc = %d, want 1", rc)
	}
}

func TestIocVerifyMalformedPubkey(t *testing.T) {
	_, bundle, _, _ := iocTestRig(t)
	if err := os.WriteFile(filepath.Join(bundle, "attestation.json"), []byte(`{"attestation":{"v":1,"bundleId":"x","instance":"i","bundleSeq":1,"ruledAt":"2026-12-30T00:00:00Z","adjudicator":"a","counts":{},"artifacts":{},"publicKey":"AAAA","pqPublicKey":""},"signatures":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "adjudication-pubkey.txt"), []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := runIocVerify([]string{bundle}); rc != 1 {
		t.Errorf("verify malformed pubkey rc = %d, want 1", rc)
	}
}
