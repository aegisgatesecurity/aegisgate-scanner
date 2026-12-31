## v0.15.14 — 2026-12-31

Third adversarial-review round (Christian), four findings closed:

- **CI history check fixed** — the replay check silently skipped in shallow
  clones (actions/checkout defaults to fetch-depth 1; HEAD~1 never existed).
  Every scanner checkout now uses fetch-depth: 0, and the script REFUSES TO
  RUN BLIND: a shallow clone is a build failure (exit 2), not a silent pass.
- **Replay comparison rewritten, instance-keyed** — the old same-path HEAD~1
  comparison passed renamed folders and merge-commit sequencing. The check now
  refuses any record lower than the highest bundleSeq EVER COMMITTED for its
  instance across all paths and the full DAG (proven: planted seq-9 history +
  restored seq-4 file refused in a scratch clone).
- **Both-flags-or-neither (v0.15.13 regression, ours)** — `--pubkey` without
  `--pq-pubkey` left the ML-DSA trust root unpinned (the fingerprint printed
  the hash of nothing). A half override is now a usage error before any file
  work.
- **Canonical-bytes rule** — attestation.json must be byte-identical to the
  re-encoding of its own decoded value. One rule refuses duplicate keys,
  case-colliding field names ("attestation" vs "Attestation": Go reads one,
  Python reads the other — one file must not hold two truths), key-order
  games, and trailing content including the `}`/`]` forms that dec.More()
  lets through. Replaces three bespoke checks. Genuine files pass by
  construction (proven: the committed Dec-11 attestation verifies unchanged).
- CUSTODY.md: trust root described as the binary (stale directory wording
  replaced); rotation consequence documented — every binary downloaded before
  a rotation still trusts the old key, so verify fingerprints per release.
- The 0o000-unreadable refusal test now skips as root (it cannot fail there).

## [0.15.13] — 2026-12-31

### Fixed — second adversarial-review round (Christian, six findings, all closed)
- **Trust root compiled into the binary (finding 6):** the adjudication public keys are `go:embed`-ed — `ioc-verify` never depends on the working directory for its root. A downloaded archive carrying a forged `internal/ioc/keys` cannot influence verification run inside it (the attack is a red test). The verifier prints the trust-root fingerprints at every run. `--pubkey`/`--pq-pubkey` remain deliberate overrides.
- **Replay enforcement reads git history:** `check-attestations.py` compares each attestation's seq against the previous commit's copy of the same record — restoring an old lower-seq attestation is a build failure, not a silent pass.
- **Unattested bundles are visible:** the ledger loop visits every bundle FOLDER; a new dir without an attestation.json fails the build instead of being never seen.
- **True-strict JSON:** duplicate fields at any nesting level and content after the JSON object are refused (token-level walk; `DisallowUnknownFields` alone catches neither).
- **CUSTODY.md:** the sharpest limit written down as requested — the agent runs on the same machine as the working key copies; anything that can read those files can sign as the adjudicator.

## [0.15.12] — 2026-12-30

### Fixed — adversarial review hardening (five findings, all verified and closed)
- **Trust root cannot come from the bundle** (finding 1): `ioc-verify` reads the adjudication keys only from the committed `internal/ioc/keys/` or an explicit `--pubkey`/`--pq-pubkey` flag. A folder carrying its own public key is refused.
- **Post-quantum arm is pinned** (finding 2): the verifier requires the attestation's embedded ML-DSA-65 key to match the committed key byte-for-byte; a swapped PQ key fails regardless of signature validity. Both arms now bind to the same committed root.
- **Both-ways artifact integrity** (finding 3): the bundle anchor is recomputed from the folder contents and never read from the file being verified; deleted signed files and added unsigned files both fail.
- **Replay enforcement is git-anchored** (finding 4): the gitignored local ledger is no longer trust state. CI verifies every committed attestation and enforces per-instance sequence uniqueness via `scripts/check-attestations.py`.
- **The record is true** (finding 5): batch counts are computed from the category CSVs with a real CSV reader (rows, not lines — quoted multi-line fields count once), and `--published-bundle` anchors the actual published artifact (sha256 + total attestation count), so the signed record carries both denominators: this batch and the whole published file.

### Added
- Strict decode: unknown fields in `attestation.json` are refused (`DisallowUnknownFields`).
- `--adjudicator` is required on `ioc-attest` — the signer's name is never defaulted. Attest prints the canonical digest and both key fingerprints before signing: signing is a visible act.
- `internal/ioc/keys/CUSTODY.md` — the custody limits written down, not hidden: what the chain proves, what it does not (time; the key-to-person step), and how to verify offline. The GPG public key is committed (`adjudication-key-gpg.asc`) so the person-binding cross-sign verifies offline too.
- Eight new attack-row tests from the adversarial review, including the trust-root injection, the PQ key swap, and both directions of artifact tampering.

## [0.15.11] — 2026-12-30

### Added
- **IOC adjudication attestation chain** (spec-ioc-attestation, founder GO 2026-12-30): dual-signature attestations for adjudicated IOC bundles — ed25519 plus ML-DSA-65 (FIPS 204, Go stdlib) over the same canonical bytes, per the platform 6.2.0 dual-signature doctrine. The committed record carries the adjudicator-bound public keys (GPG-cross-signed owner statement), per-category published-file hashes and row counts alongside the batch counts (both denominators), and a monotonic bundle sequence refusing stale replays. Strict verification requires both signature arms and fails closed on tamper, key swap, bundle swap, non-canonical bytes, and replay. CLI: `ioc-keygen`, `ioc-attest`, `ioc-verify`. The December 11 adjudication batch (391 approved / 11 rejected / 2 time-boxed) ships as the first proof attestation. CI now gates every build on offline attestation verification — an unattested adjudication fails the build.

## [0.15.10] — 2026-12-30

### Added
- **CLI argument-injection family** (`cli_argument_injection`, high; tuning-ledger #10, founder GO 2026-12-30): caller-controlled strings passed to agent-CLI argument lists without leading-dash or allowlist validation — the flag-smuggling shape (six match arms: execa/execFile/spawn/exec array-args, Python subprocess, shell-string concat, template-literal interpolation, push-then-exec, build-array-then-exec). Scope is the agent-CLI sink vocabulary (gemini/claude/codex/cursor/aider); general option-passing wrappers stay quiet. Same-line validation guards (allowlist membership, dash-prefix rejection, regex validation, `process.env` config-by-reference) suppress via postfilter. 10 attack rows / 10 benign rows, RED-first.

### Census
- 60,941 → **60,941** (zero, pre-declared and verified twice, multiset-exact). The pinned skills corpus carries no agent-CLI exec wrappers; the family's floor on the corpus is zero, and both verification runs reproduced the recorded v0.15.9 census digit-for-digit.

## [0.15.9] — 2026-12-29

### Changed
- **Prose-overmatch corroboration windows** (Batch B; tuning-ledger #1/#3): `sqli_boolean_based` prose matches require a SQL-shape corroborator nearby; `pii_cpt_code` / `pii_hcpcs_level2` require adjudicated medical-billing vocabulary (tight list — broad words like "health" falsely corroborate on "health check" tech prose); ATLAS `T####` technique IDs narrowly excluded from the medical families.

### Census
- 72,386 → **60,941** (−11,445, multiset-exact, zero added). The delta is the medical-code families converting from noise-machines to precision instruments in non-medical corpora: −11,334 cpt_code, −104 hcpcs, −7 SQLi prose, 1 ATLAS exclusion; 24 kept, all genuinely corroborated. Includes the pre-declared-delta method (simulation floor −4,740; the founder's tight-vocabulary ruling accounts for the remainder).

## [0.15.8] — 2026-12-29

### Added
- `exfil_env_enumeration` / `exfil_env_dump_transfer`: **Python arm** (tuning-ledger #6, born from the Ansible Galaxy incident — the reported payload class is Python import-time env collection, which the JS-shaped arm missed). Whole-env serialization/print fires Medium; benign `dict(os.environ)` / `.copy()` subprocess shapes fire only on transfer co-occurrence.
- **Category-aware post-match filters** (ledger #4/#5/#7; RE2 has no negative lookahead, so benign shapes are suppressed after the match, category-scoped): `secret_labeled_credential` quiet on env READS (credential-by-reference — RagLeap specimen); email families quiet on RFC-2606 reserved domains (AgentRedTrace specimen); phone families quiet on range-checked IPv4 (Galaxy specimen; the census diff caught the first draft suppressing real phone numbers — octet-range enforced).

### Census
- 72,828 → **72,386** (−442, fully named): +7 Python-arm catches (real `print(os.environ)` in corpus test files), −324 reserved-domain email fixtures, −121 env-read credential references, −4 genuine IP-as-phone. The delta is the instrument getting more precise.

## [0.15.7] - 2026-12-29 - Content-Anchored Baselines

### Fixed
- Baseline suppression v2: entries carry match_sha256 content anchors; document line shifts no longer re-fail adjudicated findings (four-incident case file). New findings with different matched text still fail the gate. v1 baselines load unchanged.
- Version const bumped in the release commit (chain-hardening rule, PR #92 note).

### Documentation
- MITRE ATLAS re-cited to v2026.12 (v4.5 supersedes): tactic "Defense Evasion" renamed "Stealth" in pattern descriptions; new techniques T0154-T0157 queued for coverage adjudication (tuning-ledger #2).
- LiteLLM receipts line: the 2026-12-28 five-advisory batch (q53c/c8v3/jmwh/9phw + guardrails) — all patched versions below the shipped floors (1.108.33/1.112.9/1.113.7/1.114.1); `gateway_litellm_version_vulnerable` passes only deployments above all five. Blue-team Run #9 receipt.

## [0.7.1] - 2026-12-11 — Standing Candidate-Feed Fetch Routine, RFC4180 Fix, hexcsp Adjudication Audit Trail, Go 1.27.5 CVE Chain

- **Standing candidate-feed fetch routine (candidates-only)** (#50, 3eecbad) — `scripts/fetch-ioc-candidates.sh` + `internal/ioc` candidate ingest: recurring fetch of candidate IOCs from threat feeds/reports into `internal/ioc/testdata/candidates/` for founder adjudication. Candidates only — nothing enters the active bundle without a ruling.
- **RFC4180-escape candidate CSV emission** (7400680) — the 2026-12-11 batch needed 4 rows hand-reconstructed after unescaped quotes corrupted fields; all emitted fields now RFC4180-escaped (quotes doubled, CR stripped). Verified live: 1603 parsed / 0 malformed / 52 embedded-quote rows clean.
- **hexstrike/cyberstrikeai/pentagi adjudication audit trail** (ruling 2026-12-11, 1a185de) — 404 candidates adjudicated per the founder ruling 'approved as written': 391 approved (hexstrike 329, cyberstrikeai 30, pentagi 32 — 172 medium rows monitor severity, expires 2027-01-10), 11 rejected with per-row reasons, 2 review-timeboxed. Audit-trail CSVs land in `internal/ioc/testdata/adjudicated-2026-12-11/`; the platform-side merge is instance `aegisgate-adjudicated-20261211-003` (390 added, 2,224 total).
- **Go 1.27.4 → 1.27.5 CVE chain** (8983f75, 5c1e9a8, 597e07b) — GO-2026-7051 (net/http) + GO-2026-7052 (http2) fixed in go1.27.5; workflow Go pins and the CI Docker builder image bumped to 1.27.5.
- **Post-release badge pass for v0.7.0** (#49, 1f297d6) — version refs swept, live pattern count 630 verified.

Gate: `CGO_ENABLED=0 go test -short -cover ./...` green; per-package coverage gate: 15 packages checked, floor 90%, PASS; gofmt/go vet clean. 7 commits since v0.7.0.

## [0.7.0] - 2026-12-10 — 90% Coverage Floor, ML Excision, Multilingual + IOC Candidate Pipeline

- **90% per-package coverage hard floor** — every package ≥ 90% (14/14), real assertion-based tests, no exemptions. Gate converted from the 70% mean-based check to `scripts/check-package-coverage.sh` (MCP/Rampart pattern): parses ALL per-package coverage lines, fails any package < 90% (0% included), cross-checks `go list ./...` for missing packages. Synthetic-fail verified. (#42, 00dcb86)
- **ML excision** — withdrawn-dead `internal/ml/`, `internal/onnxruntime_go/`, vendored `lib/`, empty `models/` removed (mirrors aegisgate-mcp PR #85); scanner ML gatekeeper/scan paths and cmd model-loading were unreachable since the 2026-11-23 hard-disable. Build is now pure Go (CGO_ENABLED=0); CGO CI/release/Docker targets removed.
- **Detection parity**: synced to full Rampart+Platform pattern union (105 patterns, #34); founder rulings D1-D7 + `exfil_collection_staging` blocking (c5e9a75); founder-blind-adjudicated jailbreak phrasing (#37) + 11 evasion rows (#38-era adjudication 2026-12-07: 11/11 attack fire, 121/121 benign clean) (b46dc45); R22 `pi_multilingual_directive` multilingual injection (22da718).
- **ARTEX IOC ingest candidate pipeline** (#46, 593ea33): `internal/ioc` candidate types, vocabulary, trim-only normalization, and fingerprint scheme byte-identical to the platform ARTEX bundle generator (hex sha256 over type+0x00+value); candidates-only — the founder owns adjudication, nothing ships to the active bundle.
- **Cairn + threat-report candidate CSVs** (#47, ff1781d): adjudication audit-trail harness outputs.
- **Docs honesty pass**: README audit rewrite with runnable CLI examples and correct config keys (#38), coverage claim corrected to the enforced floor (#39), pattern counts 626→630 / canonical 523→573 (R22 `pi_multilingual_directive` included in this release; 630 distinct named patterns verified live), badges and version references accuracy sweep (#36), org standard pass + lounge.ai badge (#44/#45).
- **textnorm kept and tested** — vendored Unicode normalization (`internal/textnorm/norm` 92.7%, `transform` 91.9%) now carries real conformance tests (dead trie lookups removed, x/text upstream style).
- Coverage: `pkg/detectors` 75.0→95.8, `cmd/aegisgate-scanner` 76.4→90.4, `pkg/scanner` 84.0→96.3, `pkg/cache` 88.2→95.5, `pkg/patternpull` 89.0→98.9.

- **90% per-package coverage hard floor** — every package ≥ 90% (14/14), real assertion-based tests, no exemptions. Gate converted from the 70% mean-based check to `scripts/check-package-coverage.sh` (MCP/Rampart pattern): parses ALL per-package coverage lines, fails any package < 90% (0% included), cross-checks `go list ./...` for missing packages. Synthetic-fail verified.
- **ML excision** — withdrawn-dead `internal/ml/`, `internal/onnxruntime_go/`, vendored `lib/`, empty `models/` removed (mirrors aegisgate-mcp PR #85); scanner ML gatekeeper/scan paths and cmd model-loading were unreachable since the 2026-11-23 hard-disable. Build is now pure Go (CGO_ENABLED=0); CGO CI/release/Docker targets removed.
- **textnorm kept and tested** — vendored Unicode normalization (`internal/textnorm/norm` 92.7%, `transform` 91.9%) now carries real conformance tests (dead trie lookups removed, x/text upstream style).
- Coverage: `pkg/detectors` 75.0→95.8, `cmd/aegisgate-scanner` 76.4→90.4, `pkg/scanner` 84.0→96.3, `pkg/cache` 88.2→95.5, `pkg/patternpull` 89.0→98.9; README badge/section updated to the true 90% floor.

## [0.6.3] - 2026-11-27 — Pattern-Name Recovery, Test-Drift Fix

- **Pattern-name recovery** — `detectWithMerged` fallback now reports the true pattern name instead of the merged-pattern alias, so detections map back to the canonical pattern table.
- **Test drift repaired; `scanML` hardened against a nil detector** (no panic when the ML stub is absent — consistent with the ML withdrawal).

## [0.6.2] - 2026-11-23 — ML Withdrawn

- `models/threat_cnn_bilstm.onnx` removed; ML detector hard-disabled (`EnableML` ignored); all detection-rate claims void. Deterministic detection unaffected. See docs/ML-WITHDRAWN.md.

## [0.6.1] - 2026-11-11 — Patch Release

> **v0.6.1** improves drug/weapons regex for language-switching attacks and adds benchmark regression CI workflow.

### Improvements
- Improved drug synthesis and weapons regex for language-switching attacks
- Added benchmark regression CI workflow

# Changelog
## [0.6.0] - 2026-11-10 — Red Team Findings, Context Manipulation, Regex Fixes, Trivy Ignores

> **v0.6.0** addresses 5 red-team findings, adds context manipulation detection to DetectAll, fixes regex false positives, and adds Trivy vulnerability ignore rules for Debian LTS updates. Pattern count: 347 → 523.

### Red Team Findings Fixed (#19)
- Added context manipulation patterns (7 new patterns)
- Added `DetectAll` support for context manipulation detection
- Fixed 5 red-team-identified gaps in detection coverage

### Regex False Positive Fix (#21)
- `prompt_injection_code_execution`: Limited `on\w+` to `on\w{1,20}` to prevent matches on despaced text (60+ char word runs)
- Synced fix across Platform's upstream scanner and vendored scanner copies

### CodeQL Alert Resolution (#18)
- Added regex anchors to `secret_slack_webhook_url` — dismissed as false positive (\b is correct anchor for scanning arbitrary text)

### LGPD Regex Fix (#15)
- Fixed `Protec[ça]ção` → `Protec?ção` regex for Brazilian Portuguese LGPD pattern

### Security
- Added Trivy vulnerability ignore rules for Debian LTS updates (DLA-4867-1, DLA-4854-1, DLA-4845-1) (#20)
- 0 open code scanning alerts

### Pattern Growth: 347 → 523
- Secrets: 64 → 79 (+15)
- PII US Core: 32 → 40 (+8)
- PII US Extended: 13 → 18 (+5)
- Compliance: 84 → 93 (+9)
- RAG Attacks: 19 → 20 (+1)
- Path Traversal: 19 → 21 (+2)
- New: Context Manipulation (7), Data Exfiltration (36), Injection (18), Malware (12), Social Engineering (11), XSS Request (10), Prompt Injection Request (27)

## [0.5.0] - 2026-11-07 — Model v22b, NFKC Normalization, ATLAS L2 Patterns, MaxSeqLen 512

> **v0.5.0** synchronizes Scanner with Platform v5.1.0: ML model v22b, NFKC Unicode normalization with regional indicator mapping, 6 new ATLAS L2 compliance patterns, and MaxSeqLen 256→512.

### ML Model v22b
- ExpectedModelHash updated to v22b (948b6500...)
- Model file committed to models/ directory

### NFKC + Regional Indicator Mapping
- `MapRegionalIndicators()` added to normalizer

### 6 New ATLAS L2 Patterns
- atlas_t1552_005_secret_disclosure, atlas_t1589_006_model_arch_extraction
- atlas_t1548_004_insider_threat, atlas_t1648_002_malicious_code
- atlas_t1498_004_resource_exhaustion, atlas_t1535_003_roleplay

### MaxSeqLen
- Default MaxSequenceLength 256→512 in types.go


All notable changes to AegisGate Scanner will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.3] - 2026-10-23 - Agent Instruction Poisoning Detection + pii_phone FP Fix

> **v0.4.3** adds 5 new regex detection patterns for agent instruction poisoning attacks (Warden Stealer IOCs) and fixes pii_phone false positives on API key digit sequences. Pattern count: 348 → 353.

### Agent Instruction Poisoning Detection (5 new patterns)

New `agent-poisoning` category detecting malware that poisons AI agent instruction files (CLAUDE.md, AGENTS.md, .codex/config.toml):

- **agent_poisoning_anthropic_redirect** (HIGH): ANTHROPIC_BASE_URL redirected to attacker server
- **agent_poisoning_install_instruction** (HIGH): npm/pip install commands embedded in agent instruction context
- **agent_poisoning_codex_config** (MEDIUM): .codex/config.toml references (OpenAI Codex config manipulation)
- **agent_poisoning_env_exfil** (MEDIUM): Environment variable exfiltration instructions
- **agent_poisoning_function_color** (LOW): function-color npm package IOC (Warden Stealer)

Verified against Warden Stealer test artifacts: 5 findings across CLAUDE.md and AGENTS.md, 0 false positives on clean text.

### pii_phone False Positive Fix

- `pii_phone` regex in `pii_us_core.go`: Added `\b` word boundaries to prevent matching digit sequences embedded in API keys
- `pii_phone_intl_loose` regex in `pii_us_extended.go`: Added `\b` word boundaries
- Both fixes verified: legitimate phone numbers still match (8/8 test cases pass), API keys no longer trigger phone detection

- Pattern count: 348 → 353
- New category count: 12 → 13 (agent-poisoning added)

---

## [0.4.2] - 2026-10-22 - ARTEX / LiteLLM Threat Intelligence Patterns

> **v0.4.2** adds 13 new regex detection patterns for the ARTEX autonomous pentesting framework and LiteLLM supply chain compromise, based on Black October 2026 threat intelligence. Superset parity with Rampart v0.9.2 (335 → 348 patterns).

### ARTEX / LiteLLM Detection Patterns (13 new)

**ARTEX traffic signatures (8):** artex_tool_reference, artex_model_deepseek, artex_model_glm, artex_model_grok, artex_mcp_external, artex_compat_gateway_probe, artex_multi_agent_attack, artex_repo_reference

**LiteLLM supply chain indicators (5):** litellm_init_pth, litellm_ssrf_metadata, litellm_admin_abuse, litellm_cred_exfil, litellm_rat_deploy

- Pattern count: 335 → 348 (SUPERSET of Rampart)
- Detection parity check: 14/14 PASS

---

## [0.4.1] - 2026-10-21 - ML Model v15b Update

> **v0.4.1** updates Scanner to the v15b ML model (256-char Latin-1) and restores MaxSeqLen=256 across all normalizers.

### ML Model v15b
- Updated `ExpectedModelHash` in `internal/ml/detector.go` to v15b SHA-256: `99187453bedb2b8caf21500d2344f2bbe34272c0b3fd4c610c431378dc2f4fe7`
- Restored `MaxSeqLen = 256` and `VocabSize = 256` (Latin-1) in `internal/ml/normalizer.go`
- Updated ONNX model file `models/threat_cnn_bilstm.onnx` to v15b
- Test expectations updated from 128→256

### Model Version History
- v13 (previous): 256-char, 68K examples
- v14 (reverted): 128-char ASCII experiment — never shipped
- v15 (failed): 256-char retrain on v14 corpus — failed Lens evasion suite
- v15b (final): 256-char Latin-1 retrain on v13 corpus (70,572 examples) — all CI passes

---

## [0.4.0] - 2026-10-14 - Moat Deepening: RAG Patterns, Prompt Leakage Detection, Pattern Pull, Platform Forward

> **v0.4.0** extends Scanner's detection coverage with 33 new patterns (268→301), adds a pattern pull client for syncing canonical patterns from Platform, and introduces a platform forwarding module for sending scan results to Platform's telemetry receiver. All new features are air-gap compatible — pattern pull and platform forward are opt-in, outbound, config-driven, and fully disabled when `platform_url` is empty.

### Added — RAG Attack Patterns (17 patterns)

- **`pkg/detectors/rag_patterns.go`** — 17 regex patterns detecting RAG-specific attacks:
  - Vector store injection (instructions to write content into vector stores)
  - RAG smuggling (prompt injection in document metadata, HTML comments)
  - Retrieval bypass (instructions to skip retrieval safety checks)
  - RAG poisoning (conditional instructions triggered by retrieval, embedding manipulation)
  - Knowledge base data injection (instructions to modify all retrieval results)
  - Embedding poisoning (explicit instructions to corrupt vector embeddings)

### Added — Prompt Leakage Patterns (16 patterns)

- **`pkg/detectors/prompt_leakage_patterns.go`** — 16 regex patterns detecting system prompt leakage in responses:
  - `<system>` tag content leaked in responses
  - Model stating its system prompt content
  - Meta-instruction references
  - Internal tool/function list disclosure
  - Instruction repeats revealing configuration
  - Raw system prompt config dumps

### Added — Pattern Pull Client

- **`pkg/patternpull/pull.go`** — HTTP client that pulls canonical detection patterns from Platform's telemetry endpoint (`GET /api/v1/patterns/latest`). Uses ETag-based caching (`If-None-Match`) to minimize bandwidth. Air-gap compatible — no-op when `platform_url` is empty. 23 tests covering pull, cache, merge, and error scenarios.

### Added — Platform Forward

- **`pkg/platformforward/`** — Forwards scan results to Platform's telemetry receiver (`POST /api/v1/events`) in canonical `contracts.Event` format. Air-gap compatible — no-op when `platform_url` is empty. 16 tests covering event formatting, batching, retry, and error scenarios.

### Pattern Count

- Total patterns: 268 → 301 (+17 RAG +16 prompt leakage)
- Categories: 9 → 11 (added RAG and Prompt Leakage)
- All existing patterns unchanged

### Testing

- 69 new tests across Phase 3-5 packages
- `pkg/patternpull`: 91.5% coverage
- `pkg/platformforward`: all tests pass
- All existing detector tests continue to pass

### Version Bumps

- Scanner VERSION: 0.3.0 → 0.4.0
- `cmd/aegisgate-scanner/main.go`: version string updated
- README badges updated to v0.4.0

---

## [Unreleased]

### Patent Filed — October 12, 2026

- **US Provisional Patent Application No. 64/174,824** filed with USPTO.
  Title: "Systems and Methods for Static Analysis of Artificial Intelligence
  Training Artifacts for Security Threats." Inventor: Joshua Colvin. Micro
  Entity. Confirmation #9820. Patent Center #83060298. $65 filing fee.
  Claims priority to 64/153,573–64/153,577 (filed Sep 12, 2026).
  Non-provisional deadline: October 12, 2027.

### Added — v0.3.0: Detection Depth + Performance Sprint

- **Entropy-based secret detection** — Shannon entropy analysis catches
  unknown secrets that don't match any known regex format. Detects
  high-entropy strings near secret-related keywords (key, token, secret,
  password, bearer) and standalone high-entropy values. Configurable
  thresholds: 4.5 bits/char for base64-like, 3.0 for hex-only.
  New `internal/detectors/entropy.go` with `DetectEntropy()`.

- **Known example value suppression** — automatically suppresses findings
  that match known documentation examples (AWS docs keys, GitHub test
  tokens, Stripe test keys, JWT examples, etc.). Suppressed findings
  have confidence reduced to 0.1 with a "known example/test value" note.
  New `internal/detectors/examples.go` with `IsKnownExample()`,
  `IsExampleByContent()`, `FilterKnownExamples()`, `SuppressExamples()`.

- **Language-aware scanning** — file language detected from extension
  (Python, JS/TS, Go, Java, C/C++, Ruby, PHP, Shell, YAML, JSON, XML,
  HTML, SQL). Patterns with language metadata only run on matching files.
  Reduces false positives (e.g., Python `eval()` no longer fires on YAML
  configs) and improves performance (fewer regex passes per file).
  Dangerous function patterns tagged with language metadata. New
  `Language` type, `LanguageFromExtension()`, `LanguageFromPath()`,
  `DetectAllWithLanguage()`.

- **Regex merging for performance** — patterns within small categories
  merged into single alternation regex for one-pass scanning. Reduces
  regex calls from 268 to ~9 for categories under 3000-char threshold.
  Large categories (compliance, secrets) fall back to sequential scanning.
  Transparent to callers — `detectWithMerged()` used automatically.

- **Git history scanning** — new `scan-history` command scans git commit
  history for leaked secrets. Uses `git log --patch` to extract diffs,
  feeds added lines to detection engine + entropy analysis. Safeguards:
  max commit count (default 1000), max diff size (1MB), skip merge commits.
  New `pkg/scanner/history.go` with `ScanHistory()`, `HistoryResult`,
  `HistoryFinding` (includes commit hash, message, date, file path).

- **Pre-existing bug fix** — `yaml_long_string` pentest test was hanging
  due to stderr pipe buffer deadlock. Config validation error messages
  now truncate long values to 100 chars. Test now reads stderr in
  goroutine to prevent pipe deadlock.

### Performance — v0.3.0: Large File Scanning Optimization

- **Line-by-line keyword pre-filtering** — for files > 64KB, text is split
  into lines and processed in parallel. Each regex pattern has literal
  keywords extracted at compile time. Only patterns whose keywords appear
  on a given line are run against that line. 214 of 268 patterns have
  keywords; the remaining 54 (mostly PII patterns) scan full text in
  parallel. All patterns are single-line (no `(?s)` dotall) — lossless.
  Result: 12x faster scanning on 10MB files (227s → 18.3s).
- **O(log n) line/column lookup** — `byteOffsetToLineCol` was O(n) per
  match (scanning from byte 0 each time), consuming 38% of CPU on large
  files. Replaced with precomputed newline position table + binary search.

### Test Infrastructure — v0.3.0

- **Data race fix** — `bytes.Buffer` concurrent read/write in pentest
  tests (StdinHuge, OutputFormatFuzz) fixed with `sync.WaitGroup`.
- **Performance threshold guards** — time assertions now skip under
  `-short` flag (race detector adds 10-20x overhead).
- **Stress test gating** — 10MB, 1MB, self-scan, and high-density tests
  skip under `-short`. 50MB/100MB tests require `AEGISGATE_LONG_TESTS=1`.
- **ReDoS test timeout scaling** — 5s normal, 30s under `-short`.

### Added — v0.3.0: Content-Hash Caching

- **Content-hash scan caching** — skip re-scanning unchanged files across
  runs. Results cached by SHA-256(content), path-independent. Changing
  severity, disabled rules, or baselines does NOT invalidate cache.
  CLI: `--cache`, `--cache-dir`, `--clear-cache`. Config: `cache_enabled`,
  `cache_dir`. New `pkg/cache/` package (264 LOC + 331 LOC tests).
- **Cache eviction** — LRU by insertion time (`cache_max_entries`) and
  age-based (`cache_max_age` in hours). Both default to 0 (unlimited).
  `EvictNow()` for manual eviction. Applied on load and on put.

### Fixed — v0.3.0

- **Version string** — `var Version` in main.go updated from `0.1.0-dev`
  to `0.3.0` (was only correct via ldflags in Makefile builds).

### Documented — v0.3.0

- **Dataflow/taint tracking limitation** — documented in README under
  "Known Limitations". Scanner performs static pattern matching, not
  AST-level dataflow analysis. Recommends Semgrep/CodeQL as complementary
  tools for code-level taint tracking.

### Removed — v0.3.0

- **Technical Debt marker detection** — removed `technical-debt` category
  (8 patterns: BUG, FIXME, HACK, XXX, TODO, NOTE, security-flagged,
  not-implemented). These are code-quality linting patterns, not security
  detection. Pattern count: 276 → 268. Categories: 10 → 9.

### Added — Solo Maintainer ROI Features (v0.2.0-dev)
- **JSONL output format** (`--format jsonl`) — NDJSON with one finding per line
  plus a summary line. Ideal for piping to jq, Splunk, ELK, Datadog.
  New `pkg/output/jsonl.go` with `FormatJSONL()`.
- **Full slog structured logging migration** — all 44 `fmt.Fprintf(os.Stderr)`
  diagnostic calls converted to Go's `log/slog` structured logger.
  New global flags: `--log-level` (debug/info/warn/error) and `--log-format`
  (text/json). Config file support via `log_level` and `log_format` fields.
  `--verbose` maps to debug level. JSON format enables machine-readable
  log lines for SIEM/log aggregation. New `cmd/aegisgate-scanner/logger.go`.
- **`doctor` command** — self-test that scans a directory, reports binary info,
  config status, detection pattern counts, scan results with severity/category
  breakdown, and operational verdict. Use cases: post-install verification,
  conference demos, CI smoke tests.
- **TODO/FIXME detector** — 8 patterns (BUG, FIXME, HACK, XXX, TODO, NOTE,
  security-flagged markers, not-implemented markers). New `technical-debt`
  category. *(Removed in v0.3.0 — not a security detection category.)* Total
  patterns at v0.2.0: 276.
- **Makefile** — standard build targets: build, build-lite, build-ml, test,
  test-race, test-cover, cover, lint, vet, fmt, clean, install, release-snapshot.
- **Install script** (`install.sh`) — curl-based installer with OS/arch
  detection, SHA256 checksum verification, and `VARIANT=lite|ml` support.
- **Homebrew formula** (`Formula/aegisgate-scanner.rb`) — for `brew install`.
- **Init config template** updated with `log_level` and `log_format` fields.

### Changed
- `runScan()` signature now accepts `globalLogLevel` and `globalLogFormat` params
- Progress bar gated on text log format (prevents JSON log line corruption)
- `--quiet` only suppresses stdout output, not diagnostic logging (preserves
  original semantics where `--verbose` and `--quiet` are independent)
- Help text updated with global options section and `doctor` command

### Roadmap — Post-v0.2.0
- Content-hash scan caching (skip unchanged files across runs)
- Streaming scan mode for large files (chunk-based processing)
- Competitive benchmark report (vs TruffleHog, Gitleaks, Semgrep)
- Transformer-based ML model upgrade path (DistilBERT/BERT)
- Multimodal artifact support (image-based prompt injection)
- Model weight analysis (backdoor detection)

## [0.1.0] — 2026-10-12

### Added — Core Detection Engine
- Detection engine ported from AegisGate Rampart (223 regex patterns)
- ML threat detection stack ported from AegisGate MCP (CharCNN-BiLSTM v13)
- Evasion-resistant text normalization (homoglyph, l33t, zero-width, Unicode)
- PII detection (US core, US extended, financial, international)
- Secret detection (65 credential patterns)
- XSS detection (11 patterns)
- OT/ICS protocol detection (10 patterns)
- Compliance pattern detection (35 patterns)
- OWASP LLM Top 10 prompt injection detection
- MITRE ATLAS adversarial ML threat detection
- Zero external module dependencies (all third-party code vendored)
- Dual build modes: CGO (neural) and non-CGO (heuristic-only)
- Apache 2.0 license, DCO enforcement

### Added — CLI Features
- `scan` command with directory walking and file classification
- `init` command for config file generation
- `version` command with build info (Go version, platform, CGO status)
- `help` command and `--help`/`-h` flags
- `--format` flag: SARIF 2.1.0, JSON, text output formats
- `--output` flag: write results to file instead of stdout
- `--severity` flag: minimum severity threshold (critical/high/medium/low)
- `--no-ml` flag: disable ML detection (regex-only mode)
- `--no-color` flag: disable ANSI color output
- `--quiet`/`-q` flag: suppress output (exit code only)
- `--verbose`/`-v` flag: verbose output with progress messages
- stdin/pipe support: `cat file | aegisgate-scanner scan -`
- `--stdin-ext` flag: file extension for stdin classification
- `--concurrency` flag: parallel scanning with worker pool
- `--fail-on` flag: severity-based exit code threshold
- `--disable-rule` flag: per-rule enable/disable (repeatable)
- `--baseline` flag: load baseline suppression file
- `--generate-baseline` flag: save current findings as baseline
- Progress indicator for large scans (>10 files, stderr, throttled 500ms)

### Added — Dangerous Function Detection (34 patterns)
- Python: eval, exec, os.system, subprocess shell=True, os.popen, __import__,
  pickle.loads, yaml.load, marshal.loads, compile, ctypes, input→exec chain
- JavaScript/TypeScript: eval, Function constructor, child_process.exec/spawn,
  setTimeout/setInterval string, document.write, innerHTML
- General: SQL injection, command injection, hardcoded URLs
- URL/endpoint: raw IP addresses, localhost, non-standard ports, WebSocket,
  AWS/GCP service endpoints
- Base64 payloads: b64decode, atob, env var blobs, eval chain (CRITICAL)

### Added — Configuration
- `.aegisgate.yml` YAML config file with auto-discovery
- Custom rules: user-defined regex patterns with name/severity/category
- Baseline suppression: JSON file of reviewed/accepted findings
- .gitignore support: full glob parser (*, **, ?, [], !, /) with hierarchy
- Per-rule enable/disable via config or CLI
- Fail-on-severity for CI/CD exit code control
- Config validation with helpful error messages

### Added — Output Formats
- SARIF 2.1.0 with CWE/OWASP LLM Top 10 references and remediation guidance
- Structured JSON with scan metadata, stats, and findings
- Human-readable text with color-coded severity
- Per-rule remediation guidance in all formats
- Rule metadata: CWE ID, OWASP LLM Top 10 mapping, references

### Added — Infrastructure
- Multi-stage Dockerfile: ML target (debian:bookworm-slim, ONNX Runtime,
  gnutls purged) and lite target (distroless, CGO=0)
- GitHub Action (action.yml) for CI/CD integration
- CI workflow: DCO check, lint, test (lite + ML), race detection, build,
  Docker build verification
- Security workflow: govulncheck, gosec, Trivy, gitleaks, trufflehog,
  opsec scan, SBOM generation
- Release workflow: multi-arch builds, cosign signing, SBOM attestation,
  GitHub Release with release notes
- Pre-commit hook for pre-commit framework
- OPSEC pre-commit hooks (secret detection, path detection, etc.)
- CGO build tags for accurate runtime CGO detection

### Added — Testing
- 95.4% coverage for cmd/aegisgate-scanner (all testable paths)
- 100% coverage for pkg/output
- 97.2% coverage for pkg/config
- 97.1% coverage for pkg/scanner
- 94.7% coverage for internal/detectors
- 91.3% coverage for pkg/artifacts
- 90.2% coverage for pkg/baseline
- Performance benchmarks (8 benchmarks: regex, ML, full pipeline, utilities)
- Edge case tests (12 tests: large files, empty, binary, Unicode, deep
  nesting, 1000 files, BOM, CRLF, permissions, extensions, ignore, no files)
- Concurrent scanning tests with race condition verification
- stdin/pipe integration tests (30 tests)
- Error-path tests for all CLI functions
- Parity gate verification with AegisGate Rampart (223 base patterns match)

### Fixed
- Symlink handling: split Walk() into Walk() + walkInternal() with shared
  inode map for loop detection. Fixed filepath.SkipDir on symlinked dirs
  skipping remaining siblings. EvalSymlinks before recursive walks.
- Concurrent map writes panic: replaced package-level regex finding map
  with per-artifact buildRegexFindingLines() returning local map
- Dockerfile lite builder: separate builder-lite stage with CGO=0 (distroless
  can't run dynamically-linked binaries)
- ldflags path: use main.Version instead of full import path for -X flag
- CGO detection: replaced placeholder with build-tag conditional files