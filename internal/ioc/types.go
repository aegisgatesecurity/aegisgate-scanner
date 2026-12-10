// SPDX-License-Identifier: Apache-2.0

package ioc

// Severity ranks a candidate's confidence. It mirrors the platform
// pkg/ioc.Severity string vocabulary ("critical", "high", "medium",
// "low", "info") so that founder adjudication can compare candidate
// severities against the active bundle without translation. The empty
// string means "unspecified" and ranks lowest.
type Severity string

// Severity ranking, strongest first.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// rank returns a numeric ordering for Severity, used when merging
// duplicates so the strongest observed severity wins. Unknown or empty
// severities rank below every named severity.
func (s Severity) rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// String returns the severity as a plain string.
func (s Severity) String() string { return string(s) }

// Candidate is a single ARTEX indicator awaiting founder adjudication.
//
// A Candidate is deliberately NOT a platform ioc.IOCAttestation: it is
// unsigned, carries adjudication metadata (Sources, Status), and must
// never be promoted into the active bundle by this package. The
// founder owns adjudication.
type Candidate struct {
	// Fingerprint is the stable identity of this candidate:
	// hex(sha256(IOCType + "\x00" + Value)). It matches the
	// fingerprint scheme used by the platform's ARTEX bundle
	// generator, so a candidate and an approved attestation for
	// the same logical IOC share a fingerprint.
	Fingerprint string `json:"fingerprint"`

	// IOCType is the candidate type vocabulary string (e.g.
	// "infrastructure_ip"). It is part of the fingerprint input.
	IOCType string `json:"iocType"`

	// Severity is the merged confidence ranking (see Severity).
	Severity Severity `json:"severity,omitempty"`

	// Value is the raw indicator (IP, domain, hash, URL, ...).
	Value string `json:"value"`

	// Sources lists the distinct origin labels that reported this
	// candidate, sorted lexicographically. Multiple upstreams
	// reporting the same fingerprint merge into one candidate.
	Sources []string `json:"sources"`

	// Confidence is the highest upstream confidence observed for
	// this candidate ("high", "medium", "low", or "").
	Confidence string `json:"confidence,omitempty"`

	// Context is the upstream human-readable note, when present.
	Context string `json:"context,omitempty"`

	// Actor is the attributed threat actor, when present.
	Actor string `json:"actor,omitempty"`

	// Framework is the upstream framework tag (e.g. "artex").
	Framework string `json:"framework,omitempty"`

	// Reported is the upstream report date, when present.
	Reported string `json:"reported,omitempty"`

	// Status is the adjudication state. Candidates produced by this
	// package are always StatusPendingAdjudication.
	Status string `json:"status"`
}

// CandidateStatus values.
const (
	// StatusPendingAdjudication marks a candidate that has not been
	// reviewed by the founder. Nothing in this state may ship.
	StatusPendingAdjudication = "pending_adjudication"
)

// CandidateBundle is the adjudication-queue envelope written under
// internal/ioc/candidates/. It mirrors the platform Bundle's wire
// shape (bundleId, instanceId, issuedAt, count, attestations) but is
// intentionally UNSIGNED and carries an explicit adjudication status:
// signing and promotion are the founder's responsibility, never this
// package's.
type CandidateBundle struct {
	// BundleID is a deterministic identifier derived from the
	// candidate fingerprints, so regenerating the same candidate set
	// yields the same BundleID.
	BundleID string `json:"bundleId"`

	// InstanceID identifies the producing scanner ingest run.
	InstanceID string `json:"instanceId"`

	// IssuedAt is the UTC timestamp of generation, RFC3339.
	IssuedAt string `json:"issuedAt"`

	// Count is the number of candidates; always == len(Candidates).
	Count int `json:"count"`

	// Status is the bundle adjudication state (always pending).
	Status string `json:"status"`

	// Candidates is the deduplicated, fingerprint-sorted candidate
	// set.
	Candidates []Candidate `json:"candidates"`
}
