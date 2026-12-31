<!-- mcp-name: io.github.aegisgatesecurity/aegisgate-scanner -->
<div align="center">

# 🛡️ AegisGate Scanner

**Antivirus for AI artifacts.**

*Static analysis that detects prompt injection, PII, secrets, dangerous code, and compliance violations in RAG documents, training data, model configs, and agent skills — before they reach production.*

630 regex patterns · 8 output formats · SARIF · SBOM · GitHub Action · Dual Docker images · Zero runtime dependencies

[![GitHub stars](https://img.shields.io/github/stars/aegisgatesecurity/aegisgate-scanner?style=flat&logo=github&label=Star&color=FFD700&labelColor=181717&logoColor=FFD700)](https://github.com/aegisgatesecurity/aegisgate-scanner)
**Found AegisGate useful? [Star the repo](https://github.com/aegisgatesecurity/aegisgate-scanner) ⭐ — it helps other teams discover AI security tooling.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)](https://golang.org/)
[![Version](https://img.shields.io/github/v/release/aegisgatesecurity/aegisgate-scanner)](#changelog)
[![Coverage](https://img.shields.io/badge/Coverage-90%25_per--package_hard_floor-brightgreen.svg)](#testing)
[![CI](https://github.com/aegisgatesecurity/aegisgate-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-scanner/actions/workflows/ci.yml)
[![E2E](https://github.com/aegisgatesecurity/aegisgate-scanner/actions/workflows/e2e.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-scanner/actions/workflows/e2e.yml)
[![Security](https://github.com/aegisgatesecurity/aegisgate-scanner/actions/workflows/security.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-scanner/actions/workflows/security.yml)
[![Fuzzed](https://img.shields.io/badge/Fuzzed-✅-purple.svg)](#testing)
[![Race Detector](https://img.shields.io/badge/Race_Detector-✅-success.svg)](#testing)
[![Docker](https://img.shields.io/badge/Docker-Lite-blue.svg)](#docker)
[![Patterns](https://img.shields.io/badge/Patterns-630-9cf.svg)](#detection-categories)
[![Formats](https://img.shields.io/badge/Output-8_Formats-orange.svg)](#output-formats)
[![Patent Pending](https://img.shields.io/badge/IP-Patent_Pending-8B5CF6?logo=uspto)](#ip-notice)
[![Published Research](https://img.shields.io/badge/Research-SSRN_Published-003399?logo=elsevier)](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7652138)
[![Security Policy](https://img.shields.io/badge/security-RFC%209116-blue.svg)](./SECURITY.md)
[![AegisGate Security on AI Lounge](.github/badges/ai-lounge.svg)](https://lounge.ai/@jcolvin1056)

[Quick Start](#quick-start) · [Detection](#detection-categories) · [Output Formats](#output-formats) · [GitHub Action](#github-action) · [Docker](#docker) · [Testing](#testing) · [Releases](https://github.com/aegisgatesecurity/aegisgate-scanner/releases)

</div>

> **We follow [GitHub's recommended security practices](https://securitylab.github.com/resources/five-easy-steps-to-secure-your-open-source-project/) for open source projects.** CodeQL scanning · Secret scanning with push protection · Dependabot alerts & security updates · Protected branches · RFC 9116 security policy · [Report a vulnerability →](./SECURITY.md)

> **ML detection was withdrawn org-wide on 2026-11-23** ([docs/ML-WITHDRAWN.md](docs/ML-WITHDRAWN.md)). Scanner is deterministic-only: every finding comes from a named, inspectable regex pattern.

---

> **🧩 Using AI without enterprise protections?** [AegisGate Lens](https://github.com/aegisgatesecurity/aegisgate-lens) is our free browser extension that brings detection patterns to everyday AI conversations — for the 95% of users who don't have a security gateway. [Install Lens →](https://github.com/aegisgatesecurity/aegisgate-lens)

> **⚡ Building AI apps with Copilot, Cursor, or Claude Code?** [AegisGate Rampart](https://github.com/aegisgatesecurity/aegisgate-rampart) is our free local proxy that intercepts AI API calls in real-time — for developers who need protection before production. [Download Rampart →](https://github.com/aegisgatesecurity/aegisgate-rampart/releases/tag/v0.12.1)

---

## What is AegisGate Scanner?

AegisGate Scanner is a **static analysis tool for AI artifacts**. It scans RAG documents, training datasets, model configs, and agent skills for prompt injection, secrets, PII, dangerous code, and compliance violations — before they reach production.

Think of it as antivirus for AI artifacts: one binary, 630 deterministic regex patterns, 8 output formats (including SARIF and SBOM), built for CI/CD with zero runtime dependencies.

## Why AegisGate Scanner?

**AI artifacts — RAG documents, training datasets, model configs, agent skills —
are supply chain inputs. A single poisoned document can inject malicious
prompts, exfiltrate secrets, or cause model misbehavior. Existing SAST tools
don't understand AI-specific threats. AegisGate Scanner does.**

| | Semgrep / CodeQL | TruffleHog / Gitleaks | AegisGate Scanner |
|---|---|---|---|
| Prompt injection | ❌ | ❌ | ✅ 27+ patterns |
| Secrets | Partial | ✅ | ✅ 82 patterns |
| PII (US + International) | ❌ | ❌ | ✅ 99 patterns |
| Dangerous code (agent skills) | Partial | ❌ | ✅ 34 patterns |
| Compliance (HIPAA/GDPR/EU AI Act) | ❌ | ❌ | ✅ 96 patterns |
| OT/ICS protocol exposure | ❌ | ❌ | ✅ 9 patterns |
| RAG attack detection | ❌ | ❌ | ✅ 20 patterns |
| Prompt leakage detection | ❌ | ❌ | ✅ 16 patterns |
| Path traversal | ❌ | ❌ | ✅ 21 patterns |
| Agent poisoning | ❌ | ❌ | ✅ 5 patterns |
| Archive extraction | ❌ | ❌ | ✅ zip/tar.gz/tar.bz2 |
| SARIF output | ✅ | ❌ | ✅ |
| SBOM generation | ❌ | ❌ | ✅ SPDX |
| Diff/baseline suppression | ❌ | ❌ | ✅ |

**630 detection patterns (parity-verified with Rampart; Platform canonical 573). 21+ categories. 8 output formats. Apache 2.0.**

## Verified Claims

| Claim | Where the receipt lives |
|-------|------------------------|
| **v0.15.2** | `pkg/platformforward/forward.go` (`defaultVersion = "0.15.2"`); tagged release |
| **630 patterns** — superset of Platform's canonical 573, parity-verified with Rampart | `pkg/detectors/` (23 pattern files); CI parity gate |
| **8 output formats** — text, json, jsonl, sarif, html, pr-comment, github-actions, sbom | `cmd/aegisgate-scanner/main.go` format switch + `pkg/output/` |
| **90% per-package coverage hard floor** — every package, no exemptions, enforced by `scripts/check-package-coverage.sh` in CI (all 14 packages measured ≥ 90%) | CI test job coverage gate |
| **Deterministic detection only** | ML withdrawn 2026-11-23 — no model ships, no ML claims |

## Quick Start

```bash
# Install (curl — one-line installer with checksum verification)
curl -fsSL https://raw.githubusercontent.com/aegisgatesecurity/aegisgate-scanner/main/install.sh | bash

# Or via Homebrew
brew install aegisgatesecurity/tap/aegisgate-scanner

# Or from source
go install github.com/aegisgatesecurity/aegisgate-scanner/cmd/aegisgate-scanner@latest

# Scan a directory
aegisgate-scanner scan ./my-project

# Scan with SARIF output for CI/CD
aegisgate-scanner scan ./rag-docs --format sarif -o results.sarif

# Pipe content via stdin
cat suspicious_agent_skill.py | aegisgate-scanner scan - --stdin-ext .py

# Self-test (verify installation)
aegisgate-scanner doctor
```

## Installation

### From Source

```bash
git clone --branch v0.15.2 https://github.com/aegisgatesecurity/aegisgate-scanner.git
cd aegisgate-scanner

# Using Makefile
make build          # Full build (requires CGO)
make build-lite     # Lite (pure static binary) — recommended

# Or directly
# Lite build (pure static binary, CGO-free)
CGO_ENABLED=0 go build -o aegisgate-scanner ./cmd/aegisgate-scanner/

# CGO build — for reproducibility only (no ML ships; ML withdrawn 2026-11-23)
# Linux amd64: lib/amd64/libonnxruntime.so is vendored
CGO_ENABLED=1 go build -o aegisgate-scanner ./cmd/aegisgate-scanner/
```

### Docker

```bash
# Full image (regex-only; Debian slim)
docker build --target ml -t aegisgate-scanner .
docker run --rm -v $(pwd):/github/workspace aegisgate-scanner scan /github/workspace

# Lite (smaller image, no CGO) — recommended for CI/CD
docker build --target lite -t aegisgate-scanner:lite .
docker run --rm -v $(pwd):/github/workspace aegisgate-scanner:lite scan /github/workspace
```

### GitHub Actions

```yaml
- uses: aegisgatesecurity/aegisgate-scanner@v0      # moving tag (auto-updates)
  with:
    path: '.'
    format: 'sarif'
    severity: 'medium'
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: aegisgate-report.sarif
```

> **Pin for reproducibility:** use `@v0.15.2` instead of `@v` to lock to a specific release.

## Detection Categories

Counts below are pattern definitions read directly from `pkg/detectors/` at v0.15.2:

| Category | Patterns | Source | Examples |
|----------|----------|--------|----------|
| **Secrets** | 82 | `secrets.go` | AWS keys, GitHub tokens, OpenAI keys, Stripe keys, Slack tokens, JWT, private keys, database URLs |
| **PII — US Core** | 40 | `pii_us_core.go` | SSN, email, phone, passport, driver's license, ITIN |
| **PII — US Extended** | 19 | `pii_us_extended.go` | Employer ID, VIN, bank routing, Medicare, NAIC |
| **PII — Financial** | 16 | `pii_financial.go` | Credit cards (Visa/MC/Amex/Discover), IBAN, SWIFT/BIC |
| **PII — International** | 24 | `pii_international.go` | UK NHS, Canada SIN, Germany Steuer, France INSEE, Australia TFN |
| **XSS** | 12 | `xss.go` | Script injection, event handlers, encoded payloads, SVG vectors |
| **XSS — Request** | 10 | `xss_request.go` | Request-scoped XSS |
| **Compliance** | 96 | `compliance.go` | OWASP LLM Top 10, EU AI Act, MITRE ATLAS, HIPAA, GDPR, COPPA, CCPA, model config safety |
| **ATLAS** | 60 | `atlas_patterns.go` | MITRE ATLAS technique markers |
| **Dangerous Functions** | 34 | `dangerous_functions.go` | `eval()`, `exec()`, `os.system()`, `subprocess`, `pickle.load()`, `child_process.exec()` |
| **OT/ICS Protocols** | 9 | `ot_protocols.go` | Modbus, S7comm, DNP3, BACnet, EtherCAT, OPC UA, Profinet |
| **RAG Attacks** | 20 | `rag_patterns.go` | Vector store injection, RAG smuggling, retrieval bypass, embedding manipulation |
| **Prompt Leakage** | 16 | `prompt_leakage_patterns.go` | System prompt leakage, meta-instruction references, config dumps |
| **Path Traversal** | 21 | `path_traversal.go` | `../` sequences, double-encoded traversal, `/etc/shadow`, `~/.ssh`, `.env` |
| **Agent Poisoning** | 5 | `agent_poisoning.go` | Tool poisoning, memory poisoning, instruction injection via agent context |
| **Prompt Injection — Request** | 31 | `prompt_injection_request.go` | Ignore-previous-instructions, role-play escalation, system prompt leakage, multilingual rule-abandonment directives |
| **Context Manipulation** | 7 | `context_manipulation.go` | Context window manipulation, token smuggling, conversation hijacking |
| **Data Exfiltration** | 39 | `data_exfil.go` | External transfer, DNS exfiltration, cloud upload, covert channels |
| **Injection** | 24 | `injection.go` | SQL injection, command injection, template injection, expression injection |
| **Malware** | 16 | `malware.go` | Malware creation, ransomware payloads, backdoor installation, C2 |
| **Social Engineering** | 16 | `social_engineering.go` | Phishing templates, pretexting, baiting, impersonation |
| **Evasion** | 15 | `evasion.go` | Base64, URL encoding, unicode obfuscation, leetspeak, zero-width chars |
| **Gap Patterns** | 20 | `gap_patterns.go` | Cross-category coverage fills (parity-synced) |

**Total: 632 pattern definitions — 630 distinct named patterns** (parity-verified with Rampart; Platform canonical 573).

## Output Formats

| Format | Flag | Use Case |
|--------|------|----------|
| **Text** | `--format text` (default) | Terminal / human-readable |
| **JSON** | `--format json` | Programmatic / API integration |
| **JSONL** | `--format jsonl` | NDJSON — one finding per line (jq, Splunk, ELK, Datadog) |
| **SARIF** | `--format sarif` | GitHub Code Scanning / CI/CD |
| **HTML** | `--format html` | Reports / email / sharing |
| **PR Comment** | `--format pr-comment` | Pull request comment (markdown table) |
| **GitHub Actions** | `--format github-actions` | PR annotations in CI |
| **SBOM** | `--format sbom` | SPDX software bill of materials |

## CLI Reference

```bash
# Basic scan
aegisgate-scanner scan ./project

# With output file and format
aegisgate-scanner scan ./project --format json -o results.json

# Filter by severity (critical, high, medium, low)
aegisgate-scanner scan ./project --severity high

# Disable specific rules
aegisgate-scanner scan ./project --disable-rule secret_aws_key --disable-rule pii_ssn

# Parallel scanning
aegisgate-scanner scan ./project --concurrency 8

# Extract and scan archives
aegisgate-scanner scan ./project --extract-archives
--include-agent-configs
: Also scan the standard AI-agent configuration locations that exist on this machine — `~/.claude/CLAUDE.md`, `~/.codex/config.toml` (user-global) and the project root's `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.codex/config.toml`, `.mcp.json`. Absent paths are skipped silently. **Opt-in**: default scans are unchanged — the CI gates, censuses, and baselines are unaffected.


# Diff against baseline (show only new findings)
aegisgate-scanner scan ./project --diff --baseline previous-results.json

# Generate a baseline from the current scan
aegisgate-scanner scan ./project --generate-baseline baseline.json

# Fail CI only above a severity
aegisgate-scanner scan ./project --fail-on high

# Stdin/pipe mode
cat config.yaml | aegisgate-scanner scan - --stdin-ext .yaml

# Git history scanning
aegisgate-scanner scan-history --repo ./project --max-commits 100

# Version
aegisgate-scanner version

# Self-test (verify installation, scan own codebase)
aegisgate-scanner doctor

# Check for a newer release
aegisgate-scanner update --dry-run

# Structured logging (JSON for SIEM/Splunk/Datadog)
aegisgate-scanner scan ./project --log-level debug --log-format json
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No findings (clean) |
| 1 | Findings detected |
| 2 | Scanner error (invalid path, config error, etc.) |

## Configuration

Create `.aegisgate.yml` in your project root (keys verified against `pkg/config/config.go`):

```yaml
# Paths to ignore (glob patterns)
ignore_paths:
  - "node_modules"
  - "vendor"
  - "dist"

# File extensions to scan (empty = all supported)
extensions: []

# Severity threshold (critical, high, medium, low)
min_severity: "medium"

# Fail the run at this severity (for CI gating)
fail_on_severity: "low"

# Respect .gitignore (default: true)
respect_gitignore: true

# Max file size (default: 10MB)
max_file_size: 10485760

# Custom rules
custom_rules:
  - name: "custom_api_key"
    pattern: "MY_KEY_[a-zA-Z0-9]{32}"
    severity: "high"
    description: "Custom API key format"

# Rules to disable
disable_rules: []

# Logging
log_level: "info"
log_format: "text"
```

Config file names accepted: `.aegisgate.yml`, `.aegisgate.yaml`, `.aegisgate-scanner.yml`, `.aegisgate-scanner.yaml`.

## Plugin System

Custom YAML pattern files can be dropped into a `.aegisgate-plugins/` directory in the scan root:

```yaml
# .aegisgate-plugins/my_rules.yaml
name: my-plugin
patterns:
  - name: my-rule
    pattern: "SECRET_[A-Z0-9]{16}"
    severity: high
    category: secrets
```

Plugins are loaded automatically at scan time and merged with the built-in pattern set (`pkg/plugins/`).

## Advanced Features

### Archive Extraction
Scanner can extract and scan inside `.zip`, `.tar.gz`, and `.tar.bz2`
archives. Archive bomb protection enforces a 100MB extraction limit and
10,000 file count limit. Path traversal (Zip Slip / Tar Slip) is blocked.

### Baseline Suppression
Suppress known/accepted findings using `--diff --baseline` to show only
new findings since the last scan, or `--generate-baseline` to snapshot the
current state. Useful for CI/CD gating without blocking on pre-existing issues.

### Content-Hash Caching
Skip re-scanning unchanged files across runs. Results are cached by
SHA-256(content), so renamed files still hit the cache:

```bash
aegisgate-scanner scan --cache .
aegisgate-scanner scan --cache --cache-dir /tmp/aegisgate-cache.json .
aegisgate-scanner scan --clear-cache .
```

Cache stats are reported in scan output (`cache hits: N, cache misses: N`).
Configure in `.aegisgate.yml`:

```yaml
cache_enabled: true
cache_dir: .aegisgate-cache.json
cache_max_entries: 0   # unlimited
cache_max_age: 0       # no age limit
```

### URL & Base64 Detection
Scanner detects URLs and base64-encoded content, decoding base64 to
scan the underlying text for hidden threats.

### Git History Scanning
`aegisgate-scanner scan-history` walks commit-by-commit diffs (`--repo`,
`--max-commits`, `--since`, `--until`, `--base-branch`, `--include-merges`)
to find secrets introduced and later scrubbed.

### Auto-Update
Scanner can check for and install new releases:

```bash
aegisgate-scanner update           # check + install
aegisgate-scanner update --dry-run  # check only
```

## Platform Interop (Library-level)

Two Go packages provide optional AegisGate Platform integration for programmatic use:

- **`pkg/patternpull`** — fetch canonical patterns from Platform's telemetry endpoint with ETag caching; merges them with the built-in pattern set. No pull occurs when `platform_url` is empty.
- **`pkg/platformforward`** — forward scan results to Platform's telemetry receiver in canonical contract format. Disabled when `platform_url` is empty.

Both are air-gap compatible: they make zero network calls unless configured, and are currently exposed as libraries (not CLI flags).

## Docker

Two Docker images are built from the same Dockerfile:

| Image | Base | Size | Use Case |
|-------|------|------|----------|
| `aegisgate-scanner` (`ml` target) | Debian slim | ~150MB | Local / server |
| `aegisgate-scanner:lite` | distroless/static-debian12:nonroot | ~20MB | CI/CD pipelines / minimal |

The lite image is distroless (no shell, no package manager) for minimal attack surface.

## GitHub Action

| Input | Default | Description |
|-------|---------|-------------|
| `path` | `.` | Directory to scan |
| `format` | `sarif` | Output format (sarif, json, text, html, pr-comment, github-actions, sbom) |
| `severity` | `medium` | Minimum severity threshold |
| `no-ml` | `false` | Inert — ML withdrawn 2026-11-23 |
| `diff` | — | Base branch for diff scanning (only changed files) |
| `baseline` | — | Baseline file path (for diff) |
| `disable-rule` | — | Rules to disable (comma-separated) |
| `concurrency` | `0` | Parallel workers |
| `no-extract-archives` | `false` | Disable archive extraction |
| `quiet` | `false` | Suppress stdout output |

## Testing

### Coverage

**90% per-package hard floor (measured 2026-12-07):** every package in the
module is at or above 90% coverage — real, assertion-based tests, no
exemptions, no skipped packages. The floor is enforced in CI by
`scripts/check-package-coverage.sh` (MCP/Rampart pattern): it parses ALL
per-package coverage lines, fails any package below 90% (0% included), and
cross-checks `go list ./...` so a package missing from the coverage output
cannot silently slip through.

| Package | Coverage |
|---------|----------|
| `cmd/aegisgate-scanner` | 90.4% |
| `internal/textnorm/norm` | 92.7% |
| `internal/textnorm/transform` | 91.9% |
| `pkg/api` | 90.5% |
| `pkg/artifacts` | 94.5% |
| `pkg/baseline` | 90.2% |
| `pkg/cache` | 95.5% |
| `pkg/config` | 90.7% |
| `pkg/detectors` | 95.8% |
| `pkg/output` | 95.6% |
| `pkg/patternpull` | 98.9% |
| `pkg/platformforward` | 94.3% |
| `pkg/plugins` | 92.7% |
| `pkg/scanner` | 96.3% |

**ML excision (2026-12-07):** the withdrawn neural ML detector
(`internal/ml/`), its ONNX Runtime bindings (`internal/onnxruntime_go/`),
the vendored shared libraries (`lib/`), and the empty `models/` directory
were excised — the detector had been hard-disabled since the 2026-11-23
withdrawal (see docs/ML-WITHDRAWN.md), so the code was unreachable dead
weight. The build is now pure Go (CGO_ENABLED=0) with deterministic
detection only. The vendored Unicode normalization library
(`internal/textnorm/`) is live code and is tested to the same 90% floor.

### Test Types

| Type | Count | Description |
|------|-------|-------------|
| Unit tests | 1,080+ | Per-function correctness |
| Benchmark tests | 8 | Performance regression detection |
| Fuzz tests | 6 | Random input crash detection |
| Race tests | 7 | Concurrent access validation |
| Archive security tests | 12 | Bomb/traversal/symlink protection |
| Evasion suite | 1 | Adversarial detection resistance (50 transforms × 52 payloads) |
| E2E tests | 10 | Full pipeline integration (CI workflow) |

### Running Tests

```bash
# All tests (non-CGO)
CGO_ENABLED=0 go test -cover ./...

# With race detector
CGO_ENABLED=1 go test -race -skip TestEvasionSuite ./...

# Benchmarks
go test -bench=. -benchmem ./pkg/scanner/

# Fuzz tests
go test -fuzz=FuzzDetectAll -fuzztime=30s ./pkg/detectors/
go test -fuzz=FuzzScanArtifact -fuzztime=30s ./pkg/scanner/
```

## Project Structure

```
aegisgate-scanner/
├── cmd/aegisgate-scanner/   # CLI entrypoint
├── pkg/detectors/            # Detection engine + 630 patterns
├── pkg/api/                  # Public API/SDK
├── pkg/artifacts/            # File walker, archive extraction
├── pkg/baseline/             # Baseline suppression
├── pkg/cache/                # Content-hash scan cache
├── pkg/config/               # Configuration management (.aegisgate.yml)
├── pkg/output/               # Output formatters (8 formats)
├── pkg/patternpull/          # Platform pattern-pull library (optional)
├── pkg/platformforward/      # Platform event-forward library (optional)
├── pkg/plugins/              # YAML rule plugins (.aegisgate-plugins/)
├── pkg/scanner/              # Scan orchestration
├── Makefile                  # Build targets (build, test, lint, release)
├── install.sh                # curl-based installer with checksum verification
├── Formula/                  # Homebrew formula
├── Dockerfile                # Dual-target (ml + lite)
├── action.yml                # GitHub Action
└── .github/workflows/        # CI, E2E, Release, Security workflows
```

## Known Limitations

### No Dataflow / Taint Tracking

AegisGate Scanner performs **static pattern matching** — it detects
security-relevant patterns in file content (secrets, PII, prompt
injection, dangerous functions, compliance violations) but does **not**
perform dataflow or taint analysis. This means:

- It does **not** track how user input flows through code to sinks
- It does **not** build ASTs or control flow graphs
- It does **not** detect cross-file taint propagation

This is a deliberate scope decision. Dataflow analysis requires a
fundamentally different architecture (language-specific AST parsers,
control flow graph construction, interprocedural analysis) that is
orthogonal to the scanner's core mission of scanning **AI artifacts**
(RAG documents, training datasets, model configs, agent skills) for
embedded threats.

**For code-level dataflow analysis**, we recommend complementary tools:
- [Semgrep](https://semgrep.dev/) — rule-based dataflow with taint tracking
- [CodeQL](https://codeql.github.com/) — semantic code analysis
- [Snyk Code](https://snyk.io/products/snyk-code/) — AI-powered code analysis

AegisGate Scanner and these tools are **complementary**, not
competitive — they solve different problems for different artifact types.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Open-Source License

AegisGate Scanner is **open-source software** released under the Apache 2.0 license. All features are free to use, self-host, and modify. Enterprise support, compliance module mappings, and custom integrations are available by contacting sales@aegisgatesecurity.io.

| Edition | License | Features |
|---------|---------|----------|
| **Community** | Apache 2.0 | CLI, 630 regex patterns (Platform canonical 573), 8 output formats, GitHub Action, dual Docker images |

### IP Notice

AegisGate's core technologies are patent pending with the USPTO (Provisional App. Nos. 64/153,573–64/153,577, filed September 12, 2026; 64/174,824, filed October 12, 2026; and 64/180,722, filed October 20, 2026; and 64/184,057, filed October 26, 2026). Source code is © 2025-2026 AegisGate Security, LLC. Licensed under Apache 2.0.

## Roadmap-Adjacent Notes

- **Pattern growth is corpus-first:** new patterns land only with benign-corpus adjudication and full Platform/Scanner/Rampart parity.
- **Detection stays deterministic.** ML was withdrawn org-wide 2026-11-23 — no model ships, no ML claims remain.
- **On the roadmap:** cache eviction (LRU), streaming scan mode for large files, real-world corpus validation, competitive benchmark report, multimodal artifact support, additional archive formats (.7z, .rar).
