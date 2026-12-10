package ioc

// parse_bundle.go is the READ side of the candidate file format:
// ParseCandidateBundle parses and validates a candidate bundle JSON file —
// the format produced by NewCandidateBundle / CandidateBundle.JSON and
// documented by schema/candidate-bundle.schema.json.
//
// This is the founder-adjudication queue format: candidates only, pending
// adjudication, never the platform's active bundle. The parser enforces the
// format contract so a malformed or adversarially edited queue file fails
// closed with a precise error instead of being trusted downstream.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ParseCandidateBundle parses and validates a candidate bundle JSON document.
//
// Validation enforces the full format contract (see
// schema/candidate-bundle.schema.json):
//
//   - strict decoding: unknown fields (bundle or candidate level) are rejected;
//   - bundle status must be "pending_adjudication" — this package never
//     parses a bundle claiming any other status (the adjudication fence);
//   - instanceID non-empty; issuedAt is RFC3339;
//   - count is non-negative and equals len(candidates);
//   - candidates are in strictly ascending fingerprint order (unique);
//   - per candidate: status pending_adjudication, non-empty value, and
//     fingerprint == Fingerprint(IOCType, Value); severity is "" or a
//     vocabulary value;
//   - bundleId equals the derived hex(sha256(join(sorted fingerprints, "\n"))).
//
// The parsed bundle is returned as-is (no normalization): validation only.
func ParseCandidateBundle(data []byte) (*CandidateBundle, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b CandidateBundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("ioc: decode candidate bundle: %w", err)
	}
	if dec.More() {
		return nil, errors.New("ioc: trailing data after candidate bundle JSON")
	}
	if err := validateBundle(&b); err != nil {
		return nil, err
	}
	return &b, nil
}

// validateBundle enforces the bundle-level invariants of the candidate format.
func validateBundle(b *CandidateBundle) error {
	if b.Status != StatusPendingAdjudication {
		return fmt.Errorf("ioc: bundle status is %q, want %q (candidates only — the founder owns adjudication)", b.Status, StatusPendingAdjudication)
	}
	if b.InstanceID == "" {
		return errors.New("ioc: instance ID is required")
	}
	if _, err := time.Parse(time.RFC3339, b.IssuedAt); err != nil {
		return fmt.Errorf("ioc: issuedAt %q is not RFC3339", b.IssuedAt)
	}
	if b.Count < 0 {
		return fmt.Errorf("ioc: count %d is negative", b.Count)
	}
	if b.Count != len(b.Candidates) {
		return fmt.Errorf("ioc: count %d does not match %d candidates", b.Count, len(b.Candidates))
	}
	for i := range b.Candidates {
		if err := validateCandidate(&b.Candidates[i]); err != nil {
			return fmt.Errorf("ioc: candidate %d: %w", i, err)
		}
		if i > 0 && b.Candidates[i-1].Fingerprint >= b.Candidates[i].Fingerprint {
			return errors.New("ioc: candidates must be sorted by fingerprint with no duplicates")
		}
	}
	if want := bundleID(b.Candidates); want != b.BundleID {
		return fmt.Errorf("ioc: bundleId %q does not match computed %q", b.BundleID, want)
	}
	return nil
}

// validateCandidate enforces the per-candidate invariants of the format.
func validateCandidate(c *Candidate) error {
	if c.Status != StatusPendingAdjudication {
		return fmt.Errorf("status is %q, want %q", c.Status, StatusPendingAdjudication)
	}
	if c.Value == "" {
		return errors.New("value is empty")
	}
	if c.Fingerprint != Fingerprint(c.IOCType, c.Value) {
		return errors.New("fingerprint does not match (type, value)")
	}
	switch c.Severity {
	case "", SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
	default:
		return fmt.Errorf("severity %q is not in the vocabulary", c.Severity)
	}
	return nil
}
