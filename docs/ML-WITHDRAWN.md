<!-- SPDX-License-Identifier: Apache-2.0 -->
# ML Detection Withdrawn (2026-11-23)

**All neural ML detection in aegisgate-scanner is WITHDRAWN and hard-disabled.**

The CharCNN-BiLSTM model (sha256 `948b6500…`) previously shipped in `models/` was trained on a corpus whose attack-side labels failed audit (~71% flip rate). All detection-rate claims derived from it are void. The model file has been removed from the repository. The ML code path remains for the upcoming retrained model, but `EnableML` is ignored and the loader refuses all models.

**Excised (2026-12-07):** the entire dead ML code path was removed — `internal/ml/`, `internal/onnxruntime_go/`, the vendored ONNX Runtime shared libraries (`lib/`), the empty `models/` directory, and the CGO build modes (mirroring aegisgate-mcp PR #85). The build is pure Go (`CGO_ENABLED=0`). `EnableML` remains an accepted-but-ignored config/flag for compatibility. The vendored Unicode normalization library (`internal/textnorm/`) is retained and tested. Reinstatement means reintroducing a retrained model and its inference stack from scratch, gated by the corpus re-audit.

**Unaffected:** all deterministic detectors (regexes, patterns, YARA-style rules), CLI, exit codes, and CI integration.

**Reinstatement:** only after a corpus re-audit, scoped rebuild, retrain, and re-baselined metrics. See the platform `docs/ML-WITHDRAWN.md` and internal report `corpus-certification-2026-11-23`.
