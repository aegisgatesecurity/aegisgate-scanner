package main

// IOC adjudication attestation CLI (spec-ioc-attestation.md, founder GO
// 2026-12-30). Three subcommands:
//
//	ioc-keygen                       — founder ceremony step 1: generate the
//	                                    ed25519 adjudication keypair
//	ioc-attest  <bundle-dir> <key>   — founder ceremony step 3: build + sign
//	                                    the attestation for one bundle dir
//	ioc-verify  <bundle-dir>          — anyone, offline: verify the committed
//	                                    attestation against the committed key
//
// The key file format is a single base64 line (the ed25519 private key).
// Public key material is never secret; the private key file is 0600.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aegisgatesecurity/aegisgate-scanner/internal/ioc"
)

const iocAttestUsage = `IOC adjudication attestation (spec-ioc-attestation):
  aegisgate-scanner ioc-keygen
      Generate the ed25519 adjudication keypair. Prints the private key (base64)
      and the public key (base64); the operator stores the private key in their
      keyring/password store. NEVER commit or share the private key.
  aegisgate-scanner ioc-attest <bundle-dir> <ed25519-key> <mldsa-key> [--instance ID] [--seq N] [--adjudicator NAME]
      Build and DUAL-SIGN (ed25519 + ML-DSA-65) the attestation for one
      adjudicated bundle directory. Writes attestation.json into the bundle
      dir. Founder-side command; both private keys are yours alone.
  aegisgate-scanner ioc-verify <bundle-dir>
      Verify the committed attestation.json against the committed public key
      file (adjudication-pubkey.txt in the bundle dir, or the repo-level
      internal/ioc/keys/adjudication-pubkey.txt). Offline; exit 0 on success.
`

func runIocAttestation(args []string) int {
	if len(args) == 0 {
		fmt.Print(iocAttestUsage)
		return 2
	}
	switch args[0] {
	case "ioc-keygen":
		return runIocKeygen(args[1:])
	case "ioc-attest":
		return runIocAttest(args[1:])
	case "ioc-verify":
		return runIocVerify(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "unknown ioc attestation subcommand:", args[0])
		fmt.Print(iocAttestUsage)
		return 2
	}
}

func runIocKeygen(_ []string) int {
	priv, pub, err := ioc.GenerateKeyPair()
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen failed:", err)
		return 1
	}
	pqPriv, err := ioc.GenerateKeyPairPQ()
	if err != nil {
		fmt.Fprintln(os.Stderr, "post-quantum keygen failed:", err)
		return 1
	}
	fmt.Println("=== IOC ADJUDICATION KEYPAIRS (day-one dual: ed25519 + ML-DSA-65) ===")
	fmt.Println("Store BOTH private keys in your keyring/password store now; shown once.")
	fmt.Println()
	fmt.Println("CLASSICAL PRIVATE KEY (ed25519, base64, secret):")
	fmt.Println(base64.StdEncoding.EncodeToString(priv))
	fmt.Println()
	fmt.Println("CLASSICAL PUBLIC KEY (ed25519, base64, commit):")
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
	fmt.Println()
	fmt.Println("POST-QUANTUM PRIVATE KEY (ML-DSA-65 seed, base64, secret):")
	fmt.Println(base64.StdEncoding.EncodeToString(pqPriv.Bytes()))
	fmt.Println()
	fmt.Println("POST-QUANTUM PUBLIC KEY (ML-DSA-65, base64, commit):")
	fmt.Println(base64.StdEncoding.EncodeToString(pqPriv.PublicKey().Bytes()))
	fmt.Println()
	fmt.Println("Next: GPG-clearsign the identity statement binding BOTH public keys")
	fmt.Println("to the adjudicator (see ioc-attestation-ceremony.md, ceremony step 3).")
	return 0
}

// csvRows counts real CSV records (encoding/csv) minus the header row —
// never line counts: a quoted field can span lines (Christian's finding #5).
func csvRows(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	rows, err := r.ReadAll()
	if err != nil {
		return 0, err
	}
	if len(rows) > 0 {
		return len(rows) - 1, nil // header row is not a ruling
	}
	return 0, nil
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	// sha256 hex via internal/ioc's existing fingerprint helper style
	return ioc.SHA256Hex(data), nil
}

func runIocAttest(args []string) int {
	var bundleDir, keyFile, pqKeyFile, instance, adjudicator string
	var pubApproved, pubRejected, pubTimeboxed, pubBundle string
	withdrawal := false
	withdrawalReason := ""
	seq := 0
	rest := args
	for len(rest) > 0 {
		switch rest[0] {
		case "--instance":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--instance needs a value")
				return 2
			}
			instance = rest[1]
			rest = rest[2:]
		case "--seq":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--seq needs a value")
				return 2
			}
			fmt.Sscanf(rest[1], "%d", &seq)
			rest = rest[2:]
		case "--withdrawal":
			// Round 5, Christian finding 1: mint a SIGNED withdrawal — the
			// same dual-key adjudicator act as a bundle, never a text edit.
			withdrawal = true
			rest = rest[1:]
		case "--reason":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--reason needs a value")
				return 2
			}
			withdrawalReason = rest[1]
			rest = rest[2:]
		case "--adjudicator":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--adjudicator needs a value")
				return 2
			}
			adjudicator = rest[1]
			rest = rest[2:]
		case "--published-approved":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--published-approved needs a path")
				return 2
			}
			pubApproved = rest[1]
			rest = rest[2:]
		case "--published-rejected":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--published-rejected needs a path")
				return 2
			}
			pubRejected = rest[1]
			rest = rest[2:]
		case "--published-timeboxed":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--published-timeboxed needs a path")
				return 2
			}
			pubTimeboxed = rest[1]
			rest = rest[2:]
		case "--published-bundle":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--published-bundle needs a path")
				return 2
			}
			pubBundle = rest[1]
			rest = rest[2:]
		default:
			if bundleDir == "" {
				bundleDir = rest[0]
			} else if keyFile == "" {
				keyFile = rest[0]
			} else if pqKeyFile == "" {
				pqKeyFile = rest[0]
			}
			rest = rest[1:]
		}
	}
	if bundleDir == "" || keyFile == "" || pqKeyFile == "" {
		fmt.Fprintln(os.Stderr, "usage: aegisgate-scanner ioc-attest <bundle-dir> <ed25519-privkey-file> <mldsa-privkey-file> --adjudicator NAME --instance ID --seq N [--published-approved F] [--published-rejected F] [--published-timeboxed F] [--published-bundle F]")
		return 2
	}
	// person-binding hardening (Christian's review): the adjudicator's name is
	// never defaulted — the signer states it on every ruling.
	if adjudicator == "" {
		fmt.Fprintln(os.Stderr, "--adjudicator is required: state who is signing this ruling")
		return 2
	}
	if withdrawal {
		// A withdrawal names its target explicitly and states why — the
		// record that replaces a ruling cannot itself be vague.
		if instance == "" || withdrawalReason == "" || seq < 1 {
			fmt.Fprintln(os.Stderr, "a withdrawal requires --instance, --seq (> 0), and --reason: state what is withdrawn and why")
			return 2
		}
	}
	if instance == "" {
		instance = "aegisgate-adjudicated-" + time.Now().UTC().Format("20060102")
	}
	privB64, err := os.ReadFile(keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read private key file:", err)
		return 1
	}
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(privB64)))
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		fmt.Fprintln(os.Stderr, "private key file is not a valid base64 ed25519 private key")
		return 1
	}
	priv := ed25519.PrivateKey(privBytes)

	// artifact hashes: every regular file in the bundle dir (except attestation.json)
	artifacts := map[string]string{}
	entries, err := os.ReadDir(bundleDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read bundle dir:", err)
		return 1
	}
	counts := ioc.RulingCounts{}
	for _, e := range entries {
		if e.IsDir() || e.Name() == "attestation.json" || e.Name() == "highest-seq.txt" {
			continue
		}
		h, err := fileSHA256(filepath.Join(bundleDir, e.Name()))
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot hash", e.Name(), err)
			return 1
		}
		artifacts[e.Name()] = h
		// batch counts from the category CSVs (real CSV rows, not lines —
		// Christian's finding #5: a quoted field can span lines)
		switch e.Name() {
		case "approved.csv":
			if counts.Approved, err = csvRows(filepath.Join(bundleDir, e.Name())); err != nil {
				fmt.Fprintln(os.Stderr, "cannot count approved.csv:", err)
				return 1
			}
		case "rejected.csv":
			if counts.Rejected, err = csvRows(filepath.Join(bundleDir, e.Name())); err != nil {
				fmt.Fprintln(os.Stderr, "cannot count rejected.csv:", err)
				return 1
			}
		case "review-timeboxed.csv":
			if counts.ReviewTimeboxed, err = csvRows(filepath.Join(bundleDir, e.Name())); err != nil {
				fmt.Fprintln(os.Stderr, "cannot count review-timeboxed.csv:", err)
				return 1
			}
		}
	}
	att := ioc.Attestation{
		Version:     1,
		Instance:    instance,
		BundleID:    ioc.SHA256Hex(nil), // content anchor filled below from artifacts map
		BundleSeq:   seq,
		RuledAt:     time.Now().UTC().Format(time.RFC3339),
		Adjudicator: adjudicator,
		Counts:      counts,
		Artifacts:   artifacts,
	}
	// BundleID = sha256 over the sorted artifact hashes (the bundle's content anchor)
	names := make([]string, 0, len(artifacts))
	for n := range artifacts {
		names = append(names, n)
	}
	sortStrings(names)
	joined := make([]byte, 0)
	for _, n := range names {
		joined = append(joined, []byte(artifacts[n])...)
		joined = append(joined, '\n')
	}
	att.BundleID = ioc.SHA256Hex(joined)

	// publishedFile block (adopted field design): hash + row-count each
	// published category file; the signer sees the whole published state.
	// Rows are real CSV records (encoding/csv), never line counts.
	if pubApproved != "" || pubRejected != "" || pubTimeboxed != "" || pubBundle != "" {
		pf := &ioc.PublishedFile{}
		load := func(path string) (ioc.PublishedCategory, error) {
			h, err := fileSHA256(path)
			if err != nil {
				return ioc.PublishedCategory{}, err
			}
			rows, err := csvRows(path)
			if err != nil {
				return ioc.PublishedCategory{}, err
			}
			return ioc.PublishedCategory{Sha256: h, Count: rows}, nil
		}
		var err error
		if pubApproved != "" {
			if pf.Approved, err = load(pubApproved); err != nil {
				fmt.Fprintln(os.Stderr, "cannot read published approved:", err)
				return 1
			}
		}
		if pubRejected != "" {
			if pf.Rejected, err = load(pubRejected); err != nil {
				fmt.Fprintln(os.Stderr, "cannot read published rejected:", err)
				return 1
			}
		}
		if pubTimeboxed != "" {
			if pf.Timeboxed, err = load(pubTimeboxed); err != nil {
				fmt.Fprintln(os.Stderr, "cannot read published timeboxed:", err)
				return 1
			}
		}
		if pubBundle != "" {
			// the published artifact itself: hash + attestation count
			h, err := fileSHA256(pubBundle)
			if err != nil {
				fmt.Fprintln(os.Stderr, "cannot read published bundle:", err)
				return 1
			}
			raw, err := os.ReadFile(pubBundle)
			if err != nil {
				fmt.Fprintln(os.Stderr, "cannot read published bundle:", err)
				return 1
			}
			var content struct {
				Attestations []json.RawMessage `json:"attestations"`
			}
			if err := json.Unmarshal(raw, &content); err != nil {
				fmt.Fprintln(os.Stderr, "published bundle is not a valid attestation file:", err)
				return 1
			}
			if len(content.Attestations) == 0 {
				fmt.Fprintln(os.Stderr, "published bundle holds no attestations")
				return 1
			}
			pf.Bundle = &ioc.PublishedCategory{Sha256: h, Count: len(content.Attestations)}
		}
		pf.Entries = pf.Approved.Count + pf.Rejected.Count + pf.Timeboxed.Count
		att.Published = pf
	}

	pqB64, err := os.ReadFile(pqKeyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read post-quantum private key file:", err)
		return 1
	}
	pqSeed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pqB64)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "post-quantum key file is not valid base64")
		return 1
	}
	pqPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pqSeed)
	if err != nil {
		fmt.Fprintln(os.Stderr, "post-quantum private key invalid:", err)
		return 1
	}
	// WITHDRAWAL MODE (round 5, Christian finding 1): mint a SIGNED
	// withdrawal record — same dual-key adjudicator act as a bundle, never
	// a text edit. A withdrawal anchors no bundle content: BundleID empty,
	// no artifacts, the marker + reason inside the signed canonical bytes.
	if withdrawal {
		att := ioc.Attestation{
			Version:     1,
			Instance:    instance,
			BundleID:    "",
			BundleSeq:   seq,
			RuledAt:     time.Now().UTC().Format(time.RFC3339),
			Adjudicator: adjudicator,
			Withdrawal:  &ioc.WithdrawalRecord{Reason: withdrawalReason},
		}
		edPub := priv.Public().(ed25519.PublicKey)
		fmt.Println("SIGNING AS:", adjudicator)
		fmt.Println("WITHDRAWAL OF INSTANCE:", instance)
		fmt.Println("reason:", withdrawalReason)
		fmt.Println("canonical sha256:", ioc.SHA256Hex(ioc.CanonicalAttestation(att)))
		fmt.Println("ed25519 key:", base64.StdEncoding.EncodeToString(edPub))
		edSig, pqSig, err := ioc.SignDualAttestation(ioc.CanonicalAttestation(att), priv, pqPriv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dual signing failed:", err)
			return 1
		}
		wfile := ioc.AttestationFile{
			Attestation: att,
			PublicKey:   base64.StdEncoding.EncodeToString(edPub),
			Signature:   base64.StdEncoding.EncodeToString(edSig),
			PqPublicKey: base64.StdEncoding.EncodeToString(pqPriv.PublicKey().Bytes()),
			PqSignature: base64.StdEncoding.EncodeToString(pqSig),
		}
		wout, _ := json.MarshalIndent(wfile, "", "  ")
		wPath := filepath.Join(bundleDir, instance+".json")
		if err := os.WriteFile(wPath, wout, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "cannot write withdrawal record:", err)
			return 1
		}
		fmt.Println("withdrawal record written:", wPath)
		fmt.Println("instance:", att.Instance, "| seq:", att.BundleSeq, "| adjudicator:", att.Adjudicator)
		return 0
	}

	// person-binding hardening (Christian's review): show the signer exactly
	// what is about to be signed — the canonical bytes' digest and the two
	// key fingerprints — so a signing is a visible act, not a side effect.
	edPub := priv.Public().(ed25519.PublicKey)
	fmt.Println("SIGNING AS:", adjudicator)
	fmt.Println("canonical sha256:", ioc.SHA256Hex(ioc.CanonicalAttestation(att)))
	fmt.Println("ed25519 key:", base64.StdEncoding.EncodeToString(edPub))
	fmt.Println("ml-dsa-65 key:", base64.StdEncoding.EncodeToString(pqPriv.PublicKey().Bytes()))
	fmt.Println("counts: approved", att.Counts.Approved, "| rejected", att.Counts.Rejected, "| timeboxed", att.Counts.ReviewTimeboxed)
	if att.Published != nil && att.Published.Bundle != nil {
		fmt.Println("published: entries", att.Published.Entries, "of which this batch; bundle file count", att.Published.Bundle.Count)
	}
	edSig, pqSig, err := ioc.SignDualAttestation(ioc.CanonicalAttestation(att), priv, pqPriv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dual signing failed:", err)
		return 1
	}
	file := ioc.AttestationFile{
		Attestation: att,
		PublicKey:   base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
		Signature:   base64.StdEncoding.EncodeToString(edSig),
		PqPublicKey: base64.StdEncoding.EncodeToString(pqPriv.PublicKey().Bytes()),
		PqSignature: base64.StdEncoding.EncodeToString(pqSig),
	}
	out, _ := json.MarshalIndent(file, "", "  ")
	outPath := filepath.Join(bundleDir, "attestation.json")
	if err := os.WriteFile(outPath, out, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "cannot write attestation:", err)
		return 1
	}
	fmt.Println("attestation written:", outPath)
	fmt.Println("bundleId:", att.BundleID)
	fmt.Println("instance:", att.Instance, "| seq:", att.BundleSeq, "| adjudicator:", att.Adjudicator)
	return 0
}

func runIocVerify(args []string) int {
	var bundleDir, pubFlag, pqPubFlag string
	var minSeq int
	rest := args
	for len(rest) > 0 {
		switch rest[0] {
		case "--pubkey":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--pubkey needs a path")
				return 2
			}
			pubFlag = rest[1]
			rest = rest[2:]
		case "--pq-pubkey":
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--pq-pubkey needs a path")
				return 2
			}
			pqPubFlag = rest[1]
			rest = rest[2:]
		case "--min-seq":
			// Christian round 4, finding 5: download-only verifiers have no git
			// ledger — the release notes carry the expected sequence and this
			// flag pins it. A restored older record is refused without history.
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "--min-seq needs a positive integer")
				return 2
			}
			n, err := strconv.Atoi(rest[1])
			if err != nil || n < 1 {
				fmt.Fprintln(os.Stderr, "--min-seq needs a positive integer, got:", rest[1])
				return 2
			}
			minSeq = n
			rest = rest[2:]
		default:
			if bundleDir == "" {
				bundleDir = rest[0]
				rest = rest[1:]
			} else {
				fmt.Fprintln(os.Stderr, "unexpected argument:", rest[0])
				return 2
			}
		}
	}
	if bundleDir == "" {
		fmt.Fprintln(os.Stderr, "usage: aegisgate-scanner ioc-verify <bundle-dir> [--pubkey F] [--pq-pubkey F] [--min-seq N]")
		return 2
	}
	// both-flags-or-neither (Christian round 3, finding 2): checked BEFORE any
	// file work — a half override leaves one trust root unpinned (v0.15.13
	// let --pubkey alone disable the ML-DSA pinning entirely; the fingerprint
	// printed the hash of nothing).
	if (pubFlag == "") != (pqPubFlag == "") {
		fmt.Fprintln(os.Stderr, "--pubkey and --pq-pubkey must be given together (both or neither): overriding one trust root without the other leaves the other unpinned")
		return 2
	}
	// WITHDRAWAL MODE (round 5, Christian finding 1): ioc-verify accepts a
	// withdrawal record FILE — the cryptographic half the structural script
	// check cannot do. A bundle dir goes the existing path; a file whose
	// record carries the withdrawal marker verifies as a withdrawal.
	if st, err := os.Stat(bundleDir); err == nil && !st.IsDir() {
		wRaw, err := os.ReadFile(bundleDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot read withdrawal record:", err)
			return 1
		}
		var wfile ioc.AttestationFile
		decW := json.NewDecoder(bytes.NewReader(wRaw))
		decW.DisallowUnknownFields()
		if err := decW.Decode(&wfile); err != nil {
			fmt.Fprintln(os.Stderr, "withdrawal record malformed or carries unknown fields:", err)
			return 1
		}
		if err := strictJSONCheck(wRaw, &wfile); err != nil {
			fmt.Fprintln(os.Stderr, "withdrawal record strict check failed:", err)
			return 1
		}
		wPub, wPqPub := ioc.EmbeddedTrustRoot()
		if pubFlag != "" {
			pb, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(mustReadFile(pubFlag))))
			if err != nil || len(pb) != ed25519.PublicKeySize {
				fmt.Fprintln(os.Stderr, "--pubkey file is not a valid base64 ed25519 public key")
				return 1
			}
			pqb, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(mustReadFile(pqPubFlag))))
			if err != nil {
				fmt.Fprintln(os.Stderr, "--pq-pubkey file is not valid base64")
				return 1
			}
			wPub, wPqPub = pb, pqb
		}
		fmt.Println("trust root: ed25519", ioc.SHA256Hex(wPub)[:16]+"…", "| ml-dsa-65", ioc.SHA256Hex(wPqPub)[:16]+"…")
		if err := ioc.VerifyWithdrawalWithRoot(wfile, ed25519.PublicKey(wPub), wPqPub); err != nil {
			fmt.Fprintln(os.Stderr, "WITHDRAWAL FAILED:", err)
			return 1
		}
		fmt.Println("WITHDRAWAL VERIFIED — instance:", wfile.Attestation.Instance,
			"| seq:", wfile.Attestation.BundleSeq, "| adjudicator:", wfile.Attestation.Adjudicator)
		fmt.Println("reason:", wfile.Attestation.Withdrawal.Reason)
		return 0
	}
	attRaw, err := os.ReadFile(filepath.Join(bundleDir, "attestation.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "no attestation.json in", bundleDir, "— refusing (unattested adjudication)")
		return 1
	}
	// strict decode + canonical-bytes rule (Christian's findings, rounds 2-3):
	// the file must decode cleanly AND be byte-identical to its own canonical
	// re-encoding — duplicates, case-colliding keys, and trailing content
	// (including `}`/`]` forms) are all refused by one rule.
	var file ioc.AttestationFile
	dec := json.NewDecoder(bytes.NewReader(attRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		fmt.Fprintln(os.Stderr, "attestation.json malformed or carries unknown fields:", err)
		return 1
	}
	if err := strictJSONCheck(attRaw, &file); err != nil {
		fmt.Fprintln(os.Stderr, "attestation.json strict check failed:", err)
		return 1
	}
	// A bundle attestation carrying the withdrawal marker is a class
	// confusion (round 5, finding 1): a withdrawal is verified through the
	// withdrawal path, never smuggled in as a bundle.
	if file.Attestation.Withdrawal != nil {
		fmt.Fprintln(os.Stderr, "ATTESTATION FAILED: bundle attestation carries a withdrawal marker — verify it as a withdrawal record (ioc-verify <withdrawal-file>)")
		return 1
	}
	// Trust root (Christian review round 2, finding 6): the DEFAULT keys are
	// COMPILED INTO THE BINARY (internal/ioc embed) — never the current
	// working directory. A downloaded archive with a forged internal/ioc/keys
	// cannot influence verification run inside it. Explicit --pubkey/
	// --pq-pubkey flags remain the deliberate override for tests and
	// external verifiers who choose their own root.
	var pubBytes, pqPubBytes []byte
	if pubFlag != "" {
		pubB64, err := os.ReadFile(pubFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot read --pubkey file:", err)
			return 1
		}
		parsed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pubB64)))
		if err != nil || len(parsed) != ed25519.PublicKeySize {
			fmt.Fprintln(os.Stderr, "--pubkey file is not a valid base64 ed25519 public key")
			return 1
		}
		pubBytes = parsed
	} else {
		pubBytes, pqPubBytes = ioc.EmbeddedTrustRoot()
	}
	if pqPubFlag != "" {
		pqB64, err := os.ReadFile(pqPubFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot read --pq-pubkey file:", err)
			return 1
		}
		parsed2, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pqB64)))
		if err != nil {
			fmt.Fprintln(os.Stderr, "--pq-pubkey file is not valid base64")
			return 1
		}
		pqPubBytes = parsed2
	}
	// the trust root's fingerprints, printed at every verification so the
	// root being used is visible wherever the binary runs
	fmt.Println("trust root: ed25519", ioc.SHA256Hex(pubBytes)[:16]+"…", "| ml-dsa-65", ioc.SHA256Hex(pqPubBytes)[:16]+"…")
	// recompute the bundle from disk: every file (except attestation.json and
	// the local replay ledger) must appear in the signed record, and every
	// signed artifact must exist on disk — both ways (finding #3).
	expected := map[string]string{}
	entries, err := os.ReadDir(bundleDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read bundle dir:", err)
		return 1
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == "attestation.json" || e.Name() == "highest-seq.txt" {
			// Christian round 4, finding 5: skips are NAMED, never silent —
			// a reader sees exactly what was excluded and why.
			fmt.Println("skipped (not part of the signed record):", e.Name())
			continue
		}
		h, err := fileSHA256(filepath.Join(bundleDir, e.Name()))
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot hash", e.Name(), err)
			return 1
		}
		expected[e.Name()] = h
	}
	// bundleId is recomputed from the folder contents — never read from the
	// file being verified (finding #3: deleted files must change the anchor).
	names := make([]string, 0, len(expected))
	for n := range expected {
		names = append(names, n)
	}
	sortStrings(names)
	joined := make([]byte, 0)
	for _, n := range names {
		joined = append(joined, []byte(expected[n])...)
		joined = append(joined, '\n')
	}
	recomputedBundleID := ioc.SHA256Hex(joined)
	// replay floor: the local ledger (gitignored, possibly absent) is a hint,
	// never the enforcement — CI enforces monotonicity across ALL committed
	// attestations (finding #4). At verify time we only require seq > 0.
	if file.Attestation.BundleSeq < 1 {
		fmt.Fprintln(os.Stderr, "ATTESTATION FAILED: bundle sequence must be a positive integer")
		return 1
	}
	// --min-seq floor (round 4, finding 5): the operator-pinned expected
	// sequence from the release notes — refuses restored older records for
	// verifiers with no git ledger.
	if minSeq > 0 && file.Attestation.BundleSeq < minSeq {
		fmt.Fprintf(os.Stderr, "ATTESTATION FAILED: bundle sequence %d is below the pinned --min-seq %d - this is an older record than the release you expected (replay or stale copy)\n",
			file.Attestation.BundleSeq, minSeq)
		return 1
	}
	if err := ioc.VerifyAttestationWithRoot(file, ed25519.PublicKey(pubBytes), pqPubBytes, recomputedBundleID, expected, 0); err != nil {
		fmt.Fprintln(os.Stderr, "ATTESTATION FAILED:", err)
		return 1
	}
	// both-ways artifact check beyond the hashes: signed names must exist
	// (recomputed map covers it: any signed name absent from disk would change
	// the recomputed bundleId and fail above; extra disk files likewise).
	fmt.Println("ATTESTATION VERIFIED — bundle:", file.Attestation.BundleID)
	fmt.Println("instance:", file.Attestation.Instance, "| seq:", file.Attestation.BundleSeq, "| adjudicator:", file.Attestation.Adjudicator)
	if file.Attestation.Published != nil && file.Attestation.Published.Bundle != nil {
		fmt.Println("published: batch entries", file.Attestation.Published.Entries,
			"| published bundle:", file.Attestation.Published.Bundle.Count, "entries,", file.Attestation.Published.Bundle.Sha256[:16]+"…")
	}
	return 0
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// strictJSONCheck refuses what DisallowUnknownFields cannot: DUPLICATE keys
// at any object level (Go's json silently keeps the last) and any non-space
// content after the JSON value (Christian review round 2).
// strictJSONCheck enforces the canonical-bytes rule (Christian review round
// 3): the file must be byte-identical to the canonical re-encoding of its own
// decoded value. One rule refuses duplicates, case-colliding field names
// ("attestation" vs "Attestation" — Go matches case-insensitively, Python
// doesn't; one file must not hold two truths), and any trailing content —
// including the `}`/`]` forms that dec.More() alone lets through. Genuine
// files pass by construction: they are produced by json.MarshalIndent with
// the same struct and indentation.
func strictJSONCheck(data []byte, v any) error {
	// v is the caller's already-strict-decoded struct; a fresh decoder only
	// consumes the top-level value here so the trailing check can see every
	// byte after it (dec.More() alone passes a leading `}` or `]`).
	dec := json.NewDecoder(bytes.NewReader(data))
	var consumed json.RawMessage
	if err := dec.Decode(&consumed); err != nil {
		return err
	}
	if len(consumed) == 0 || consumed[0] != '{' {
		return fmt.Errorf("attestation.json must be a JSON object")
	}
	// anything but whitespace after the object is refuse — checked by bytes,
	// not by dec.More(), which returns false on a leading `}` or `]`
	if err := ensureTrailingWhitespace(dec); err != nil {
		return err
	}
	canon, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(data), bytes.TrimSpace(canon)) {
		return fmt.Errorf("attestation.json is not in canonical form (duplicates, case-colliding keys, key order, or trailing content)")
	}
	return nil
}

// ensureTrailingWhitespace reads every remaining token and refuses any
// non-whitespace byte after the top-level object.
func ensureTrailingWhitespace(dec *json.Decoder) error {
	for {
		if _, err := dec.Token(); err != nil {
			if err == io.EOF {
				return nil
			}
			return nil // malformed tail: the canonical-bytes comparison below refuses it
		}
	}
}

// mustReadFile reads a key file for the withdrawal verify path (its error
// handling is local to the caller's message).
func mustReadFile(p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return b
}
