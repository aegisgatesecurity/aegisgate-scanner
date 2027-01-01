// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// IOC Adjudication Attestation — ed25519 person-attribution chain
// =========================================================================
// Spec: .workingdirectory/spec-ioc-attestation.md (founder GO 2026-12-30).
// Closes the authorship gap: the bundle's BundleID is a content hash
// (integrity, not authorship); the platform's ECDSA keyring signature shows
// which KEY, never which PERSON. This chain adds a dedicated adjudication
// keypair held by the adjudicator alone, person-bound by a GPG cross-signature
// (keys/adjudication-key.asc), and a per-bundle canonical attestation whose
// signature covers the ruling itself. Offline verification, zero deps
// (crypto/ed25519 is stdlib), no services.
//
// Replay closure: BundleSeq is monotonic — the verifier takes the highest
// sequence it has seen and refuses anything at or below it, so an old
// attestation cannot republish an old bundle as newer.
// =========================================================================

package ioc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// PublishedCategory anchors one published category file: its sha256 and its
// row count (CSV rows without the header, per the adopted field design).
type PublishedCategory struct {
	Sha256 string `json:"sha256"`
	Count  int    `json:"count"`
}

// PublishedFile carries the published-file totals alongside the batch counts
// (adopted 2026-12-30 from Christian Janbjer's INTYGA field design): the
// signer sees the whole published file, not just the batch — both
// denominators rule.
type PublishedFile struct {
	Entries   int               `json:"entries"`
	Approved  PublishedCategory `json:"approved"`
	Rejected  PublishedCategory `json:"rejected"`
	Timeboxed PublishedCategory `json:"timeboxed"`
	// Bundle anchors the actual published artifact (the full merge file the
	// feed serves, e.g. artex-adjudicated-*.json): its sha256 and its total
	// attestation count. Count here is entries in the published file, which
	// includes earlier batches — the signer sees both denominators.
	Bundle *PublishedCategory `json:"publishedBundle,omitempty"`
}

// RulingCounts carries the adjudication outcome counts into the signed record.
type RulingCounts struct {
	Approved        int `json:"approved"`
	Rejected        int `json:"rejected"`
	ReviewTimeboxed int `json:"review_timeboxed"`
}

// Attestation is the canonical signed record of one adjudication ruling.
// Field order is the canonical order — encoding/json emits struct fields in
// declaration order, and CanonicalAttestation marshals with no whitespace.
type Attestation struct {
	Version     int               `json:"v"`
	Instance    string            `json:"instance"`
	BundleID    string            `json:"bundleId"`
	BundleSeq   int               `json:"bundleSeq"`
	RuledAt     string            `json:"ruledAt"`
	Adjudicator string            `json:"adjudicator"`
	Counts      RulingCounts      `json:"counts"`
	Artifacts   map[string]string `json:"artifacts"`
	Published   *PublishedFile    `json:"publishedFile,omitempty"`
	// Withdrawal (round 5, Christian finding 1): non-nil marks this record
	// as a SIGNED withdrawal of the named instance, minted by ioc-attest
	// through the same dual-key path as a bundle — the adjudicator's act,
	// never a text edit. A withdrawal carries no artifacts: the canonical
	// bytes cover the marker, the instance, and the withdrawal's own
	// (strictly increasing) sequence.
	Withdrawal *WithdrawalRecord `json:"withdrawal,omitempty"`
}

// WithdrawalRecord carries the withdrawal semantics inside the signed
// attestation: why the instance's bundle is being withdrawn.
type WithdrawalRecord struct {
	Reason string `json:"reason"`
}

// AttestationFile is the committed artifact: the attestation, the signer's
// public key (base64), the signature over the canonical bytes (base64), and
// the post-quantum dual-signature arm (ML-DSA-65, base64) — day-one dual
// per founder GO 2026-12-30, matching the platform's 6.2.0 dual-signature
// doctrine: classical plus post-quantum over the same canonical bytes.
type AttestationFile struct {
	Attestation Attestation `json:"attestation"`
	PublicKey   string      `json:"publicKey"`
	Signature   string      `json:"signature"`
	PqPublicKey string      `json:"pqPublicKey"`
	PqSignature string      `json:"pqSignature"`
}

// CanonicalAttestation returns the exact bytes the signature covers:
// struct-ordered, no-whitespace JSON of the attestation.
func CanonicalAttestation(att Attestation) []byte {
	b, err := json.Marshal(att)
	if err != nil {
		// Attestation contains only marshallable types; a marshal failure is a
		// programming error, and signing must never proceed on unknown bytes.
		panic(fmt.Sprintf("attestation marshal failed: %v", err))
	}
	return b
}

// SignAttestation signs the canonical bytes with the adjudicator's private key.
func SignAttestation(canonical []byte, priv ed25519.PrivateKey) []byte {
	return ed25519.Sign(priv, canonical)
}

// GenerateKeyPair creates a new adjudication keypair. Used by the keygen
// command (founder ceremony) and by tests.
func GenerateKeyPair() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// GenerateKeyPairPQ creates the post-quantum adjudication keypair
// (ML-DSA-65, FIPS 204 — Go 1.27 stdlib, zero deps).
func GenerateKeyPairPQ() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA65())
}

// SignDualAttestation signs the canonical bytes with BOTH arms — ed25519 and
// ML-DSA-65 — returning (classicalSignature, pqSignature). Day-one dual
// doctrine: the committed record carries both over the same bytes.
func SignDualAttestation(canonical []byte, edPriv ed25519.PrivateKey, pqPriv *mldsa.PrivateKey) ([]byte, []byte, error) {
	edSig := ed25519.Sign(edPriv, canonical)
	pqSig, err := pqPriv.SignDeterministic(canonical, nil)
	if err != nil {
		return nil, nil, err
	}
	return edSig, pqSig, nil
}

// SHA256Hex returns the hex sha256 of b (the content-hash spelling used by
// BundleID and the attestation artifact hashes).
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var (
	ErrSignatureMismatch  = errors.New("attestation signature does not verify")
	ErrKeyMismatch        = errors.New("attestation signer is not the committed trust root")
	ErrBundleMismatch     = errors.New("attestation bundleId does not match the bundle being verified")
	ErrArtifactMismatch   = errors.New("attestation artifact hash does not match the artifact on disk")
	ErrStaleSequence      = errors.New("attestation bundleSeq is not above the highest sequence already seen (stale replay)")
	ErrMalformedKey       = errors.New("attestation public key is malformed")
	ErrMalformedSignature = errors.New("attestation signature is malformed")
	ErrPqMissing          = errors.New("attestation carries no post-quantum signature (day-one dual doctrine: strict verification requires both arms)")
	ErrPqMismatch         = errors.New("attestation post-quantum signature does not verify (ML-DSA-65)")
)

// VerifyAttestationWithRoot is the full offline verification: the signer must
// be the committed trust root (the cross-signed adjudication key), the
// signature must verify over the canonical bytes, the bundle must match, the
// artifact hashes must match what is on disk, and the sequence must be above
// the highest seen. root is ed25519.PublicKey; rootPQ is the committed
// ML-DSA-65 public key (raw bytes) — the attestation's embedded PQ key must
// match it exactly, so the post-quantum arm binds to the same committed root
// as the classical arm (Christian's finding #2: an unpinned PQ key means the
// strength is ed25519 alone).
func VerifyAttestationWithRoot(file AttestationFile, root ed25519.PublicKey, rootPQ []byte, expectedBundleID string, expectedArtifacts map[string]string, highestSeenSeq int) error {
	pub, err := base64.StdEncoding.DecodeString(file.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ErrMalformedKey
	}
	if string(pub) != string(root) {
		return ErrKeyMismatch
	}
	if rootPQ != nil {
		embPQ, err := base64.StdEncoding.DecodeString(file.PqPublicKey)
		if err != nil || !bytes.Equal(embPQ, rootPQ) {
			return ErrPqMismatch
		}
	}
	return verifyAttestationCommon(file, pub, expectedBundleID, expectedArtifacts, highestSeenSeq, true)
}

// VerifyWithdrawalWithRoot (round 5, Christian finding 1): verifies a
// SIGNED withdrawal record against the committed trust root — the same
// dual-signature path as a bundle (root-pinned ed25519 + ML-DSA-65 over the
// canonical bytes), plus the withdrawal semantics: the marker must be
// present, the instance named, and the record's own sequence positive.
// Sequence-vs-history monotonicity stays with the CI ledger (the script
// holds the git history); this verifies the CRYPTOGRAPHIC half that the
// structural script check cannot.
func VerifyWithdrawalWithRoot(file AttestationFile, root ed25519.PublicKey, rootPQ []byte) error {
	if file.Attestation.Withdrawal == nil {
		return fmt.Errorf("not a withdrawal record (withdrawal marker missing)")
	}
	if file.Attestation.Instance == "" {
		return fmt.Errorf("withdrawal record names no instance")
	}
	// A withdrawal carries no bundle artifacts: expected empty in both
	// directions, and the sequence floor is > 0 (the caller enforces
	// strictly-greater-than-history separately).
	return VerifyAttestationWithRoot(file, root, rootPQ, "", map[string]string{}, 0)
}

// VerifyAttestation verifies the signature chain using the public key carried
// in the attestation file. NOTE: this variant authenticates integrity, not
// identity — a file can carry any key with its own signature. Identity
// requires VerifyAttestationWithRoot with the committed, GPG-cross-signed key
// (spec doctrine: never read trust from the artifact being verified).
func VerifyAttestation(file AttestationFile, expectedBundleID string, expectedArtifacts map[string]string, highestSeenSeq int) error {
	pub, err := base64.StdEncoding.DecodeString(file.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ErrMalformedKey
	}
	return verifyAttestationCommon(file, pub, expectedBundleID, expectedArtifacts, highestSeenSeq, false)
}

func verifyAttestationCommon(file AttestationFile, pub ed25519.PublicKey, expectedBundleID string, expectedArtifacts map[string]string, highestSeenSeq int, requirePQ bool) error {
	sig, err := base64.StdEncoding.DecodeString(file.Signature)
	if err != nil {
		return ErrMalformedSignature
	}
	if !ed25519.Verify(pub, CanonicalAttestation(file.Attestation), sig) {
		return ErrSignatureMismatch
	}
	// Post-quantum arm: a PRESENT but invalid PQ signature always fails; the
	// strict (committed-root) path additionally requires it — day-one dual.
	if file.PqSignature != "" {
		pqPubB, err := base64.StdEncoding.DecodeString(file.PqPublicKey)
		if err != nil {
			return ErrPqMismatch
		}
		pqPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pqPubB)
		if err != nil {
			return ErrPqMismatch
		}
		pqSig, err := base64.StdEncoding.DecodeString(file.PqSignature)
		if err != nil {
			return ErrPqMismatch
		}
		if err := mldsa.Verify(pqPub, CanonicalAttestation(file.Attestation), pqSig, nil); err != nil {
			return ErrPqMismatch
		}
	} else if requirePQ {
		return ErrPqMissing
	}
	if file.Attestation.BundleID != expectedBundleID {
		return ErrBundleMismatch
	}
	for name, want := range expectedArtifacts {
		if got, ok := file.Attestation.Artifacts[name]; !ok || got != want {
			return fmt.Errorf("%w: %s", ErrArtifactMismatch, name)
		}
	}
	if file.Attestation.BundleSeq <= highestSeenSeq {
		return ErrStaleSequence
	}
	return nil
}
