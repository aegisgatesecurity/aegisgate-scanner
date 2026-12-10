package ioc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestNewCandidateBundleValidationErrors(t *testing.T) {
	issued := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		instance string
		cands    []Candidate
		wantErr  string
	}{
		{
			name:     "empty instance ID",
			instance: "",
			cands:    []Candidate{},
			wantErr:  "ioc: instance ID is required",
		},
		{
			name:     "empty candidate value",
			instance: "inst-1",
			cands: []Candidate{{
				Fingerprint: Fingerprint("infrastructure_ip", ""),
				IOCType:     "infrastructure_ip",
				Value:       "",
				Status:      StatusPendingAdjudication,
			}},
			wantErr: "ioc: candidate 0 has empty value",
		},
		{
			name:     "fingerprint does not match value",
			instance: "inst-1",
			cands: []Candidate{{
				Fingerprint: Fingerprint("infrastructure_ip", "8.8.8.8"),
				IOCType:     "infrastructure_ip",
				Value:       "9.9.9.9", // fingerprint computed over a different value
				Status:      StatusPendingAdjudication,
			}},
			wantErr: "ioc: candidate 0 fingerprint does not match (type, value)",
		},
		{
			name:     "non-pending candidate status",
			instance: "inst-1",
			cands: []Candidate{{
				Fingerprint: Fingerprint("infrastructure_ip", "8.8.8.8"),
				IOCType:     "infrastructure_ip",
				Value:       "8.8.8.8",
				Status:      "approved",
			}},
			wantErr: `ioc: candidate 0 has status "approved", want "pending_adjudication"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewCandidateBundle(tt.instance, issued, tt.cands)
			if err == nil {
				t.Fatalf("NewCandidateBundle error = nil, want %q", tt.wantErr)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("error = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestNewCandidateBundleHappyPath(t *testing.T) {
	// A non-UTC input zone must be normalized to UTC on the wire.
	issued := time.Date(2026, 12, 10, 12, 30, 0, 0, time.FixedZone("CST", -6*3600))
	cands := []Candidate{
		{
			Fingerprint: Fingerprint("infrastructure_ip", "8.8.8.8"),
			IOCType:     "infrastructure_ip",
			Severity:    SeverityHigh,
			Confidence:  "high",
			Value:       "8.8.8.8",
			Sources:     []string{"feed-b", "feed-a"},
			Framework:   "artex",
			Status:      StatusPendingAdjudication,
		},
		{
			Fingerprint: Fingerprint("infrastructure_domain", "c2.evil.example"),
			IOCType:     "infrastructure_domain",
			Severity:    SeverityCritical,
			Confidence:  "critical",
			Value:       "c2.evil.example",
			Sources:     []string{"feed-c"},
			Framework:   "artex",
			Status:      StatusPendingAdjudication,
		},
	}
	b, err := NewCandidateBundle("inst-1", issued, cands)
	if err != nil {
		t.Fatalf("NewCandidateBundle: %v", err)
	}
	if b.InstanceID != "inst-1" {
		t.Errorf("instanceID = %q", b.InstanceID)
	}
	if b.Status != StatusPendingAdjudication {
		t.Errorf("status = %q, want %q", b.Status, StatusPendingAdjudication)
	}
	if b.Count != 2 {
		t.Errorf("count = %d, want 2", b.Count)
	}
	if b.IssuedAt != "2026-12-10T18:30:00Z" {
		t.Errorf("issuedAt = %q, want 2026-12-10T18:30:00Z (normalized to UTC)", b.IssuedAt)
	}
	if len(b.BundleID) != 64 {
		t.Errorf("bundleID length = %d, want 64 hex chars", len(b.BundleID))
	}
	if _, err := hex.DecodeString(b.BundleID); err != nil {
		t.Errorf("bundleID not hex: %v", err)
	}
	if len(b.Candidates) != 2 {
		t.Fatalf("len(candidates) = %d, want 2", len(b.Candidates))
	}
	// Candidates are sorted by fingerprint ascending.
	if b.Candidates[0].Fingerprint >= b.Candidates[1].Fingerprint {
		t.Errorf("candidates not fingerprint-sorted: %q >= %q", b.Candidates[0].Fingerprint, b.Candidates[1].Fingerprint)
	}
	// The multi-source candidate's sources are deduped and sorted.
	var ipCand *Candidate
	for i := range b.Candidates {
		if b.Candidates[i].IOCType == "infrastructure_ip" {
			ipCand = &b.Candidates[i]
			break
		}
	}
	if ipCand == nil {
		t.Fatal("infrastructure_ip candidate missing from bundle")
	}
	if strings.Join(ipCand.Sources, ",") != "feed-a,feed-b" {
		t.Errorf("sources = %q, want [feed-a feed-b]", ipCand.Sources)
	}
}

func TestNewCandidateBundleEmptyAllowed(t *testing.T) {
	b, err := NewCandidateBundle("inst-empty", time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatalf("NewCandidateBundle(nil candidates): %v", err)
	}
	if b.Count != 0 {
		t.Errorf("count = %d, want 0", b.Count)
	}
	if len(b.Candidates) != 0 {
		t.Errorf("len(candidates) = %d, want 0", len(b.Candidates))
	}
	// Empty candidate set hashes sha256 of the empty join.
	sum := sha256.Sum256([]byte(""))
	if want := hex.EncodeToString(sum[:]); b.BundleID != want {
		t.Errorf("bundleID = %q, want sha256(\"\") = %q", b.BundleID, want)
	}
}

func TestBundleIDDeterministicAcrossInputOrder(t *testing.T) {
	mk := func(typ, val string) Candidate {
		return Candidate{
			Fingerprint: Fingerprint(typ, val), IOCType: typ, Value: val,
			Status: StatusPendingAdjudication,
		}
	}
	a := mk("infrastructure_ip", "8.8.8.8")
	d := mk("infrastructure_domain", "evil.example")
	u := mk("url", "https://evil.example/x")

	issued := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	b1, err := NewCandidateBundle("inst", issued, []Candidate{a, d, u})
	if err != nil {
		t.Fatal(err)
	}
	b2, err := NewCandidateBundle("inst", issued, []Candidate{u, a, d})
	if err != nil {
		t.Fatal(err)
	}
	if b1.BundleID != b2.BundleID {
		t.Fatalf("bundleID differs across input order: %q vs %q", b1.BundleID, b2.BundleID)
	}
	// The ID is exactly hex(sha256(join(sorted fingerprints, "\n"))),
	// computed independently here to pin the documented scheme.
	fps := []string{
		Fingerprint("infrastructure_ip", "8.8.8.8"),
		Fingerprint("infrastructure_domain", "evil.example"),
		Fingerprint("url", "https://evil.example/x"),
	}
	sort.Strings(fps)
	sum := sha256.Sum256([]byte(strings.Join(fps, "\n")))
	if want := hex.EncodeToString(sum[:]); b1.BundleID != want {
		t.Errorf("bundleID = %q, want independently derived %q", b1.BundleID, want)
	}
	// A different candidate set yields a different ID.
	b3, err := NewCandidateBundle("inst", issued, []Candidate{a, d})
	if err != nil {
		t.Fatal(err)
	}
	if b3.BundleID == b1.BundleID {
		t.Errorf("bundleID collision across different sets: %q", b3.BundleID)
	}
}

func TestCandidateBundleJSONCanonical(t *testing.T) {
	b := testBundle(t)
	first, err := b.JSON()
	if err != nil {
		t.Fatalf("JSON(): %v", err)
	}
	second, err := b.JSON()
	if err != nil {
		t.Fatalf("JSON(): %v", err)
	}
	if string(first) != string(second) {
		t.Fatalf("JSON() not stable across calls")
	}
	if !strings.HasSuffix(string(first), "\n") {
		t.Errorf("JSON() does not end with trailing newline: %q", string(first)[len(first)-2:])
	}
	if !strings.Contains(string(first), "\n  \"bundleId\"") {
		t.Errorf("JSON() not 2-space indented:\n%s", first)
	}
	// Wire keys match the documented schema (pinned by types_test.go too).
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(first, &raw); err != nil {
		t.Fatalf("unmarshal JSON(): %v", err)
	}
	for _, key := range []string{"bundleId", "instanceId", "issuedAt", "count", "status", "candidates"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("wire JSON missing key %q", key)
		}
	}
	if len(raw) != 6 {
		t.Errorf("wire JSON has %d top-level keys, want 6", len(raw))
	}
}

func TestWriteJSONFile(t *testing.T) {
	b := testBundle(t)
	want, err := b.JSON()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("happy path creates dirs and writes 0644", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "nested", "dir", "candidates.json")
		if err := b.WriteJSONFile(out); err != nil {
			t.Fatalf("WriteJSONFile: %v", err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("read back: %v", err)
		}
		if string(got) != string(want) {
			t.Errorf("file content differs from JSON():\ngot:  %s\nwant: %s", got, want)
		}
		fi, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o644 {
			t.Errorf("file mode = %o, want 0644", perm)
		}
	})

	t.Run("error when output path is a directory", func(t *testing.T) {
		if err := b.WriteJSONFile(t.TempDir()); err == nil {
			t.Fatal("WriteJSONFile onto a directory: error = nil, want error")
		}
	})

	t.Run("error when parent path component is a file", func(t *testing.T) {
		base := t.TempDir()
		blocker := filepath.Join(base, "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(blocker, "sub", "candidates.json")
		if err := b.WriteJSONFile(out); err == nil {
			t.Fatal("WriteJSONFile under a file: error = nil, want error")
		}
	})

	t.Run("overwrites existing file", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "candidates.json")
		if err := b.WriteJSONFile(out); err != nil {
			t.Fatal(err)
		}
		second := testBundle(t)
		second.InstanceID = "changed"
		if err := second.WriteJSONFile(out); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), `"instanceId": "changed"`) {
			t.Errorf("overwrite did not replace content:\n%s", got)
		}
	})
}

// testBundle builds a small valid bundle for format tests.
func testBundle(t *testing.T) *CandidateBundle {
	t.Helper()
	b, err := NewCandidateBundle("test-instance", time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), []Candidate{
		{
			Fingerprint: Fingerprint("infrastructure_ip", "8.8.8.8"),
			IOCType:     "infrastructure_ip",
			Severity:    SeverityHigh,
			Confidence:  "high",
			Value:       "8.8.8.8",
			Sources:     []string{"feed-a"},
			Framework:   "artex",
			Status:      StatusPendingAdjudication,
		},
	})
	if err != nil {
		t.Fatalf("test bundle: %v", err)
	}
	return b
}
