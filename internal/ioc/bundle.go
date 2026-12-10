// SPDX-License-Identifier: Apache-2.0

package ioc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// NewCandidateBundle validates candidates, deduplicates them, and returns the
// adjudication-queue envelope. It fails if any candidate has an empty value, a
// fingerprint that does not match Fingerprint(IOCType, Value), or a status
// other than StatusPendingAdjudication — candidates entering a bundle must be
// internally consistent. The returned bundle carries Count == len(Candidates),
// Status == StatusPendingAdjudication, and a deterministic BundleID:
//
//	hex(sha256(strings.Join(sortedFingerprints, "\n")))
//
// so regenerating the same candidate set yields the same BundleID. An empty
// candidate set is allowed (Count 0; BundleID is the sha256 of the empty
// string) — callers that consider empty output an error should check Count.
func NewCandidateBundle(instanceID string, issuedAt time.Time, cands []Candidate) (*CandidateBundle, error) {
	if instanceID == "" {
		return nil, fmt.Errorf("ioc: instance ID is required")
	}
	deduped := Dedupe(cands)
	if deduped == nil {
		// Keep the wire shape stable: an empty candidate set must encode
		// as "candidates": [], never null (schema requires an array).
		deduped = []Candidate{}
	}
	for i, c := range deduped {
		if c.Value == "" {
			return nil, fmt.Errorf("ioc: candidate %d has empty value", i)
		}
		if c.Fingerprint != Fingerprint(c.IOCType, c.Value) {
			return nil, fmt.Errorf("ioc: candidate %d fingerprint does not match (type, value)", i)
		}
		if c.Status != StatusPendingAdjudication {
			return nil, fmt.Errorf("ioc: candidate %d has status %q, want %q", i, c.Status, StatusPendingAdjudication)
		}
	}
	return &CandidateBundle{
		BundleID:   bundleID(deduped),
		InstanceID: instanceID,
		IssuedAt:   issuedAt.UTC().Format(time.RFC3339),
		Count:      len(deduped),
		Status:     StatusPendingAdjudication,
		Candidates: deduped,
	}, nil
}

// bundleID derives the deterministic bundle identifier from the sorted
// candidate fingerprints.
func bundleID(cands []Candidate) string {
	fps := make([]string, 0, len(cands))
	for _, c := range cands {
		fps = append(fps, c.Fingerprint)
	}
	// Candidates arrive fingerprint-sorted from Dedupe, but sort defensively
	// so the ID does not depend on input order.
	sort.Strings(fps)
	sum := sha256.Sum256([]byte(strings.Join(fps, "\n")))
	return hex.EncodeToString(sum[:])
}

// JSON returns the canonical JSON encoding of the bundle: indented, with a
// trailing newline, so committed candidate files are byte-stable.
func (b *CandidateBundle) JSON() ([]byte, error) {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("ioc: encode candidate bundle: %w", err)
	}
	return append(data, '\n'), nil
}

// WriteJSONFile writes the bundle's canonical JSON to path, creating parent
// directories as needed. The file is written with mode 0644 (candidate files
// contain no secrets; they are pending adjudication, not approved IOCs).
func (b *CandidateBundle) WriteJSONFile(path string) error {
	data, err := b.JSON()
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("ioc: create candidate directory: %w", err)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("ioc: write candidate file: %w", err)
	}
	return nil
}
