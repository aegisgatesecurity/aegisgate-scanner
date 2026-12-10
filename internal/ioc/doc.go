// SPDX-License-Identifier: Apache-2.0
// Package ioc provides ARTEX IOC ingest candidate preparation for the
// AegisGate adjudication queue.
//
// This package prepares, parses, deduplicates, and formats IOC candidates
// from external threat intelligence sources (community repos, IC3 flash
// advisories). All candidates are PENDING FOUNDER ADJUDICATION — this
// package never ships IOCs to the active detection bundle.
//
// Repository fence: aegisgate-scanner (Forge-W2).
package ioc
