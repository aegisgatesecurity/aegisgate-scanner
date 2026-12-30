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

## Verification

Anyone, offline:

    aegisgate-scanner ioc-verify <bundle-dir>

The trust root is this directory — never a key found inside the bundle being
verified. External verifiers may pass `--pubkey`/`--pq-pubkey` explicitly;
doing so replaces the trust root by the caller's choice.
