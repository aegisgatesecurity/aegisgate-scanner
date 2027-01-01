package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Christian round 4, finding 5: a download-only verifier has no git ledger,
// so ioc-verify gains --min-seq N — the release notes carry the expected
// sequence, and a restored older record is refused even without history.
func TestIocVerifyMinSeqRefusesOlder(t *testing.T) {
	// attested at seq 4 (via the rig shape) so the below-case has room:
	_, bundle, edKey, pqKey := iocTestRig(t)
	if rc := iocAttestQuiet(t, []string{bundle, edKey, pqKey, "--instance", "t-minseq", "--seq", "4", "--adjudicator", "tester"}); rc != 0 {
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
	keyArgs := []string{"--pubkey", writeB64(t, full[32:]), "--pq-pubkey", pqPubFromSeed(t, pqKey)}
	seq := 4
	if rc := iocVerifyQuiet(t, append([]string{bundle, "--min-seq", itoa(seq + 1)}, keyArgs...)); rc != 1 {
		t.Errorf("verify with --min-seq %d (attested %d) rc = %d, want 1", seq+1, seq, rc)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle, "--min-seq", itoa(seq)}, keyArgs...)); rc != 0 {
		t.Errorf("verify with --min-seq == attested seq rc = %d, want 0", rc)
	}
	if rc := iocVerifyQuiet(t, append([]string{bundle, "--min-seq", itoa(seq - 1)}, keyArgs...)); rc != 0 {
		t.Errorf("verify with --min-seq below attested rc = %d, want 0", rc)
	}
}

// --min-seq with a non-integer is a usage error.
func TestIocVerifyMinSeqUsage(t *testing.T) {
	bundle, _ := iocVerifiedBundle(t)
	if rc := iocVerifyQuiet(t, []string{bundle, "--min-seq", "not-a-number"}); rc != 2 {
		t.Errorf("verify --min-seq garbage rc = %d, want 2 (usage error)", rc)
	}
	if rc := iocVerifyQuiet(t, []string{bundle, "--min-seq"}); rc != 2 {
		t.Errorf("verify --min-seq with no value rc = %d, want 2", rc)
	}
}

// Christian round 4, finding 5 (the silence part): skipped entries inside a
// bundle (subfolders, highest-seq.txt) must be NAMED, not silently ignored.
func TestIocVerifySkipsAreNamed(t *testing.T) {
	bundle, _ := iocVerifiedBundle(t)
	if err := os.MkdirAll(filepath.Join(bundle, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "highest-seq.txt"), []byte("4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := iocVerifyOutput(t, []string{bundle})
	if !strings.Contains(out, "subdir") || !strings.Contains(out, "highest-seq.txt") {
		t.Errorf("verify output must NAME skipped entries; got:\n%s", out)
	}
	if !strings.Contains(out, "skipped (not part of the signed record): subdir") {
		t.Errorf("the subdir skip must carry the standard label; got:\n%s", out)
	}
}

// helpers (test-local): extract bundleSeq from attestation.json, small itoa,
// and a capturing verify runner.
func extractSeq(t *testing.T, attRaw []byte) int {
	t.Helper()
	s := string(attRaw)
	i := strings.Index(s, "\"bundleSeq\":")
	if i < 0 {
		t.Fatal("no bundleSeq in attestation")
	}
	rest := s[i+len("\"bundleSeq\":"):]
	n := 0
	started := false
	for _, c := range rest {
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
			started = true
		} else if started {
			break
		}
	}
	if !started {
		t.Fatal("no digits after bundleSeq")
	}
	return n
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

func iocVerifyOutput(t *testing.T, args []string) string {
	t.Helper()
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	_ = runIocVerify(args)
	w.Close()
	os.Stdout = old
	buf := make([]byte, 65536)
	n, _ := r.Read(buf)
	return string(buf[:n])
}

func writeB64(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pub.txt")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(b)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func pqPubFromSeed(t *testing.T, pqKey string) string {
	t.Helper()
	raw, err := os.ReadFile(pqKey)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return writeB64(t, priv.PublicKey().Bytes())
}
