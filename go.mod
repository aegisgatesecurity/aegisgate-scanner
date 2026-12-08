module github.com/aegisgatesecurity/aegisgate-scanner

go 1.27.4

// External dependencies:
//   pkg/contracts — canonical event/pattern schema (type definitions only,
//   no runtime behavior). Used by pkg/platformforward to emit canonical events.
//
// All other third-party code is vendored into internal/ — see NOTICE for details.
// Runs air-gapped without network connectivity.
// Pure Go build (CGO_ENABLED=0): the withdrawn neural ML detector was
// excised 2026-12-07 (internal/ml, internal/onnxruntime_go, lib/, models/).
// See docs/ML-WITHDRAWN.md.

replace github.com/aegisgatesecurity/aegisgate-platform => ../consolidated/aegisgate-platform

require github.com/aegisgatesecurity/aegisgate-platform v1.3.8
