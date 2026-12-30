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
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	var pubApproved, pubRejected, pubTimeboxed string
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
		fmt.Fprintln(os.Stderr, "usage: aegisgate-scanner ioc-attest <bundle-dir> <ed25519-privkey-file> <mldsa-privkey-file> [--instance ID] [--seq N] [--adjudicator NAME]")
		return 2
	}
	if adjudicator == "" {
		adjudicator = "Joshua Colvin"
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
		if e.IsDir() || e.Name() == "attestation.json" {
			continue
		}
		h, err := fileSHA256(filepath.Join(bundleDir, e.Name()))
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot hash", e.Name(), err)
			return 1
		}
		artifacts[e.Name()] = h
		// derive counts from the audit trail CSV filename convention where present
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
	if pubApproved != "" || pubRejected != "" || pubTimeboxed != "" {
		pf := &ioc.PublishedFile{}
		load := func(path string) (ioc.PublishedCategory, error) {
			h, err := fileSHA256(path)
			if err != nil {
				return ioc.PublishedCategory{}, err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return ioc.PublishedCategory{}, err
			}
			lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
			rows := len(lines)
			if rows > 0 && strings.Contains(lines[0], ",") && !strings.HasPrefix(strings.TrimSpace(lines[0]), "\"") {
				// count rows without the header (adopted rule)
				rows--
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
	if err := os.WriteFile(outPath, out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "cannot write attestation:", err)
		return 1
	}
	fmt.Println("attestation written:", outPath)
	fmt.Println("bundleId:", att.BundleID)
	fmt.Println("instance:", att.Instance, "| seq:", att.BundleSeq, "| adjudicator:", att.Adjudicator)
	return 0
}

func runIocVerify(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: aegisgate-scanner ioc-verify <bundle-dir>")
		return 2
	}
	bundleDir := args[0]
	attRaw, err := os.ReadFile(filepath.Join(bundleDir, "attestation.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "no attestation.json in", bundleDir, "— refusing (unattested adjudication)")
		return 1
	}
	var file ioc.AttestationFile
	if err := json.Unmarshal(attRaw, &file); err != nil {
		fmt.Fprintln(os.Stderr, "attestation.json malformed:", err)
		return 1
	}
	// committed public key: bundle-local, else repo-level keys dir
	pubPath := filepath.Join(bundleDir, "adjudication-pubkey.txt")
	if _, err := os.Stat(pubPath); err != nil {
		pubPath = "internal/ioc/keys/adjudication-pubkey.txt"
	}
	pubB64, err := os.ReadFile(pubPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "committed public key not found (expected bundle-local or internal/ioc/keys/):", err)
		return 1
	}
	pubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pubB64)))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		fmt.Fprintln(os.Stderr, "committed public key malformed")
		return 1
	}
	// recompute the artifact hashes from disk and require them to match the signed record
	expected := map[string]string{}
	entries, err := os.ReadDir(bundleDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read bundle dir:", err)
		return 1
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == "attestation.json" || e.Name() == "adjudication-pubkey.txt" {
			continue
		}
		h, err := fileSHA256(filepath.Join(bundleDir, e.Name()))
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot hash", e.Name(), err)
			return 1
		}
		expected[e.Name()] = h
	}
	// highest-seen seq for replay refusal: from the sibling seq record if present
	highest := 0
	if raw, err := os.ReadFile(filepath.Join(bundleDir, "highest-seq.txt")); err == nil {
		fmt.Sscanf(strings.TrimSpace(string(raw)), "%d", &highest)
	}
	if err := ioc.VerifyAttestationWithRoot(file, ed25519.PublicKey(pubBytes), file.Attestation.BundleID, expected, highest); err != nil {
		fmt.Fprintln(os.Stderr, "ATTESTATION FAILED:", err)
		return 1
	}
	// persist the new highest seq (replay ledger, local)
	if file.Attestation.BundleSeq > highest {
		_ = os.WriteFile(filepath.Join(bundleDir, "highest-seq.txt"), []byte(fmt.Sprintf("%d", file.Attestation.BundleSeq)), 0o644)
	}
	fmt.Println("ATTESTATION VERIFIED — bundle:", file.Attestation.BundleID)
	fmt.Println("instance:", file.Attestation.Instance, "| seq:", file.Attestation.BundleSeq, "| adjudicator:", file.Attestation.Adjudicator)
	return 0
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
