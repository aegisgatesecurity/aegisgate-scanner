package ioc

import (
	_ "embed"
	"encoding/base64"
)

// Embedded trust root (spec follow-up: Christian's review round 2, finding 6,
// founder GO 2026-12-31): the adjudication public keys are PUBLIC and are
// compiled into the binary so that `ioc-verify` never depends on the current
// working directory for its trust root. A forged tree that ships its own
// internal/ioc/keys/ cannot influence verification run from inside it.
// The --pubkey/--pq-pubkey flags remain the explicit override for tests and
// external verifiers.
//
//go:embed keys/adjudication-pubkey.txt
var embeddedEd25519Pubkey []byte

//go:embed keys/adjudication-pubkey-mldsa.txt
var embeddedMLDSAPubkey []byte

// EmbeddedTrustRoot returns the compiled-in adjudication public keys as
// DECODED key bytes (ed25519 public half 32 bytes, ML-DSA-65 public key),
// ready for verification use.
func EmbeddedTrustRoot() (ed25519Pub []byte, mldsaPub []byte) {
	ed, err := base64.StdEncoding.DecodeString(string(trimKeyFile(embeddedEd25519Pubkey)))
	if err != nil {
		return nil, nil
	}
	pq, err := base64.StdEncoding.DecodeString(string(trimKeyFile(embeddedMLDSAPubkey)))
	if err != nil {
		return nil, nil
	}
	return ed, pq
}

func trimKeyFile(b []byte) []byte {
	s := string(b)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return []byte(s)
}
