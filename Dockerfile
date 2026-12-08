# SPDX-License-Identifier: Apache-2.0
# AegisGate Scanner — Multi-stage Production Build (CLI Static Analysis Tool)
# =========================================================================
# Build:
#   docker build -t aegisgate-scanner:latest .
#
# Run:
#   docker run --rm -v "$PWD:/github/workspace" aegisgate-scanner:latest scan /github/workspace
#
# AegisGate Scanner is a CLI tool for scanning AI artifacts — RAG document
# stores, training datasets, model configuration files, and agent skill
# packages — for prompt injection, PII exposure, hardcoded secrets, and
# compliance violations, using deterministic detection.
#
# ML EXCISED 2026-12-07: the withdrawn neural threat detector (internal/ml,
# internal/onnxruntime_go, vendored ONNX Runtime, models/) was removed.
# The build is pure Go (CGO_ENABLED=0). See docs/ML-WITHDRAWN.md.
#
# The runtime stage is debian:bookworm-slim rather than distroless because
# the GitHub Action entrypoint (/entrypoint.sh) requires a POSIX shell.
#
# Hardening:
#   - Runs as non-root (dedicated scanner user).
#   - No EXPOSE ports — this is a CLI tool, not a server.
#   - No HEALTHCHECK — CLI invocation is ephemeral.
# =========================================================================

# ---------------------------------------------------------------------------
# Builder stage: pure Go, CGO disabled, static binary.
# ---------------------------------------------------------------------------
FROM golang:1.27.4-bookworm AS builder

WORKDIR /build

# Copy go.mod first for layer caching of module download.
COPY go.mod ./

# Copy the rest of the source tree.
COPY . .

# Build arguments (overridable via --build-arg).
ARG VERSION=0.6.2

ENV CGO_ENABLED=0

# Build the scanner binary.
RUN go build \
    -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /aegisgate-scanner ./cmd/aegisgate-scanner/

# ===========================================================================
# Target: scanner — pure-Go binary on debian:bookworm-slim (shell for the
# GitHub Action entrypoint), non-root.
# ===========================================================================
FROM debian:bookworm-slim AS scanner

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    useradd -m -s /usr/sbin/nologin scanner && \
    mkdir -p /github/workspace && \
    chown -R scanner:scanner /github/workspace && \
    rm -rf /var/lib/apt/lists/*

# Copy the scanner binary and the GitHub Action entrypoint script.
COPY --from=builder /aegisgate-scanner /usr/local/bin/aegisgate-scanner
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh /usr/local/bin/aegisgate-scanner

# WORKDIR for GitHub Action usage — host repo is mounted here.
WORKDIR /github/workspace

# Non-root.
USER scanner

# No EXPOSE — CLI tool, not a server.
# No HEALTHCHECK — CLI invocation is ephemeral.

ENTRYPOINT ["/entrypoint.sh"]
