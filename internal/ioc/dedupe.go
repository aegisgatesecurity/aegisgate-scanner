// SPDX-License-Identifier: Apache-2.0

package ioc

import "sort"

// Dedupe merges candidates that share a Fingerprint into one candidate and
// returns the result sorted by fingerprint (ascending byte order). Merging
// rules:
//
//   - Sources: union of all contributing source labels, deduplicated and
//     sorted lexicographically.
//   - Severity/Confidence: the strongest observed severity wins (IC3 rows
//     carry no confidence, so a merge with an indicators.csv row keeps the
//     indicators.csv confidence).
//   - Context, Actor, Framework, Reported: first non-empty value in input
//     order wins.
//
// The merge is deterministic for a given input order, and the output order is
// canonical (fingerprint-sorted), so regenerating the same upstream data
// yields a byte-identical candidate set.
func Dedupe(cands []Candidate) []Candidate {
	if len(cands) == 0 {
		return nil
	}
	type entry struct {
		cand Candidate
	}
	byFP := make(map[string]*entry, len(cands))
	order := make([]string, 0, len(cands))

	for _, c := range cands {
		e, ok := byFP[c.Fingerprint]
		if !ok {
			cp := c
			cp.Sources = append([]string(nil), c.Sources...)
			byFP[c.Fingerprint] = &entry{cand: cp}
			order = append(order, c.Fingerprint)
			continue
		}
		mergeCandidate(&e.cand, c)
	}

	out := make([]Candidate, 0, len(order))
	for _, fp := range order {
		out = append(out, byFP[fp].cand)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	for i := range out {
		out[i].Sources = normalizedSources(out[i].Sources)
	}
	return out
}

// mergeCandidate folds src into dst (in place). dst must be an existing
// entry keyed by the same fingerprint.
func mergeCandidate(dst *Candidate, src Candidate) {
	if src.Severity.rank() > dst.Severity.rank() {
		dst.Severity = src.Severity
		dst.Confidence = src.Confidence
	}
	if dst.Context == "" {
		dst.Context = src.Context
	}
	if dst.Actor == "" {
		dst.Actor = src.Actor
	}
	if dst.Framework == "" {
		dst.Framework = src.Framework
	}
	if dst.Reported == "" {
		dst.Reported = src.Reported
	}
	dst.Sources = append(dst.Sources, src.Sources...)
}

// normalizedSources returns a copy of sources that is deduplicated and sorted
// lexicographically. nil/empty input yields an empty (non-nil) slice so the
// JSON encoding is stable ("sources": [] rather than omitted).
func normalizedSources(sources []string) []string {
	seen := make(map[string]struct{}, len(sources))
	out := make([]string, 0, len(sources))
	for _, s := range sources {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
