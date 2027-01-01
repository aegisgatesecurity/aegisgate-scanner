# IOC adjudication key custody

Written down, not hidden. These are the custody limits of the adjudication
attestation chain — what the signatures prove, and what they do not.

## What the keys are

- `adjudication-pubkey.txt` — the classical ed25519 public key.
- `adjudication-pubkey-mldsa.txt` — the post-quantum ML-DSA-65 public key.
- `adjudication-key.asc` — the adjudicator's identity statement, GPG
  clear-signed by the AegisGate release-signing key.
- `adjudication-key-gpg.asc` — the public half of that GPG key, committed so
  the cross-signature is verifiable offline by anyone.

The two private keys are held by the adjudicator of record alone. They never
enter CI, this repository, or any machine image. If both private keys and the
GPG key are compromised together, an attacker can issue rulings that look
valid; that boundary is the custody model — the chain binds rulings to a key
whose custody is a human responsibility, and states that plainly.

## What the chain proves

- A bundle's contents, counts, and published-file anchors were signed by the
  committed keys (both arms: classical and post-quantum).
- The signing happened as a visible act: `ioc-attest` prints the canonical
  digest and both key fingerprints and requires an explicit `--adjudicator`.
- Rulings are replay-protected by per-instance sequence monotonicity across
  the committed attestations (the git history is the ledger).

## What it does not prove

- **Time.** Git commit dates and `ruledAt` fields are self-attested by the
  signer's clock. Proving time requires an external timestamp authority and
  a network path — outside the offline doctrine. Recorded as an open item,
  not silently assumed.
- **Which human, cryptographically.** The GPG cross-sign binds the
  adjudication keys to an identity statement, and the identity statement
  names the adjudicator. The binding of that name to a physical person is
  custody and process, not mathematics. Anyone who can read the two private
  key files can sign as the adjudicator; protect the files accordingly.

## The sharpest limit (Christian's read, 2026-12-31)

The agent that helps run this repository operates on the same machine as the
working copies of the adjudication keys' owner. Anything that can read those
two files can sign as the adjudicator. The chain binds rulings to a key whose
custody is a human responsibility — it cannot bind the key to the hand, and
it does not pretend to. Operational consequence: the private key files are
0600 and owner-only by design, and the moment the machine's own integrity is
in question, the honest move is re-minting and re-signing under a new key
(the rotation path is cheap: attestations re-verify against whatever root the
committed keys define).

## Verification

Anyone, offline:

    aegisgate-scanner ioc-verify <bundle-dir>

The trust root is COMPILED INTO THE BINARY (both adjudication public keys are
embedded at build time via `internal/ioc/embed.go` and printed as
fingerprints at every verify) — never a key found inside the bundle being
verified, and never the working directory. External verifiers may pass
`--pubkey`/`--pq-pubkey` explicitly, TOGETHER (both or neither: a half
override leaves one trust root unpinned and is refused); doing so replaces
the trust root by the caller's choice.

Rotation consequence (Christian, round 3): because the trust root lives in
the binary, a key rotation does not untrust binaries already downloaded —
every copy built before the rotation still verifies against the OLD key.
Rotation is therefore cheap and re-minting is the remedy on any doubt about
machine integrity, but verifiers should check the printed fingerprints
against the published ones for the release they are running.

### Published trust-root fingerprints (round 4, finding 5)

The canonical fingerprints of the current adjudication trust root, published
here so a download-only verifier with no git ledger can pin them by hand
(compute: `sha256` of the base64-decoded public key bytes; the binary prints
the first 16 hex chars of each on every verify):

- **Ed25519:** `5af7b53f208dd4133db644d2f6da2a082dc899f2d7cfaf81fbc09a96994e5c93`
- **ML-DSA-65:** `bb257812ab728c181d9658c0b1e83d7e642c34e1c33b97ff70dfc8018aec5e8a`

Companions for download-only verifiers (round 4, finding 5): the expected
bundle sequence number for each adjudication instance is carried in the
release notes — `ioc-verify --min-seq N` pins it, refusing any older record
without needing git history. Every skipped entry inside a bundle
(subfolders, `highest-seq.txt`) is NAMED in the verify output — never a
silent exclusion.

## Post-quantum horizon (USG joint statement, 2026-12-30)

The USG's follow-up PQC statement places Ed25519 on the accelerated-migration
list (prime-field EC other than P-384/P-521), directing migration toward
NIST's PQC standards. This chain's day-one dual-signature design is the
migration path already walked: every attestation carries an ML-DSA-65
(FIPS 204) signature over the same canonical bytes, and strict verification
REQUIRES the PQ arm (pinned to the committed key since v0.15.12). The
classical arm remains for near-term compatibility; the PQ arm is not an
upgrade-in-waiting but a load-bearing signature on every ruling today.
When Ed25519 ages out of policy, the attestations do not need re-signing to
remain post-quantum-bound — the ML-DSA-65 signature is already there.

Concrete timeline (NIST cryptographic algorithm transition schedule,
published 2026-12-30, superseding SP 800-131A / NIST IR 8547): Ed25519 and
curves below 384 bits are DEPRECATED NOW, with NIST recommending migration
off them immediately; DISALLOWED after 2027-12-31 — with the stated
exception for "verifying signatures and recomputing keys for information
that is already protected," under which every attestation signed before
that date remains verifiable indefinitely. New attestations continue to
dual-sign (compatibility + PQ in one record); the strict verifier's
requirement of BOTH arms already exceeds the exception's floor.
Machine-readable transition status: NIST publishes per-algorithm status
as JSON/CSV (csrc.nist.gov crypto-transitions timelines) — the reference
source for the platform-wide crypto posture audit.
