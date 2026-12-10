// SPDX-License-Identifier: Apache-2.0

package ioc

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint computes the stable identity of an IOC candidate:
//
//	hex(sha256(IOCType + "\x00" + Value))
//
// This is byte-for-byte the scheme used by the platform's ARTEX bundle
// generator (cmd/aegisgate-ioc-artex), so a candidate prepared here and
// a founder-approved attestation for the same (type, value) share the
// same fingerprint. The NUL separator prevents type/value boundary
// collisions (e.g. type "a", value "bc" vs type "a\x00b", value "c").
//
// The function is pure and safe for concurrent use.
func Fingerprint(iocType, value string) string {
	sum := sha256.Sum256([]byte(iocType + "\x00" + value))
	return hex.EncodeToString(sum[:])
}
