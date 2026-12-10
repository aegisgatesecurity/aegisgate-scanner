package ioc

import (
	"reflect"
	"testing"
)

func TestDedupeNilAndEmpty(t *testing.T) {
	if got := Dedupe(nil); got != nil {
		t.Fatalf("Dedupe(nil) = %v, want nil", got)
	}
	if got := Dedupe([]Candidate{}); got != nil {
		t.Fatalf("Dedupe(empty slice) = %v, want nil", got)
	}
}

func TestDedupeSingleCandidateNormalizesSources(t *testing.T) {
	in := []Candidate{{
		Fingerprint: Fingerprint("infrastructure_ip", "8.8.8.8"),
		IOCType:     "infrastructure_ip",
		Severity:    SeverityHigh,
		Confidence:  "high",
		Value:       "8.8.8.8",
		Sources:     []string{"src-b", "", "src-a", "src-b"},
		Status:      StatusPendingAdjudication,
	}}
	got := Dedupe(in)
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	c := got[0]
	if c.Fingerprint != Fingerprint("infrastructure_ip", "8.8.8.8") {
		t.Errorf("fingerprint = %q", c.Fingerprint)
	}
	if !reflect.DeepEqual(c.Sources, []string{"src-a", "src-b"}) {
		t.Errorf("sources = %q, want [src-a src-b] (deduped, sorted, empties dropped)", c.Sources)
	}
	// Input slice must not be mutated.
	if !reflect.DeepEqual(in[0].Sources, []string{"src-b", "", "src-a", "src-b"}) {
		t.Errorf("input sources mutated: %q", in[0].Sources)
	}
}

func TestDedupeMergesByFingerprint(t *testing.T) {
	fp := Fingerprint("infrastructure_domain", "c2.evil.example")
	a := Candidate{
		Fingerprint: fp,
		IOCType:     "infrastructure_domain",
		Severity:    SeverityMedium,
		Confidence:  "medium",
		Value:       "c2.evil.example",
		Sources:     []string{"src-b", "src-a"},
		Context:     "ctx-first",
		Actor:       "",
		Framework:   "artex",
		Reported:    "2026-12-01",
		Status:      StatusPendingAdjudication,
	}
	b := Candidate{
		Fingerprint: fp,
		IOCType:     "infrastructure_domain",
		Severity:    SeverityCritical,
		Confidence:  "critical",
		Value:       "c2.evil.example",
		Sources:     []string{"src-a", "src-c"},
		Context:     "ctx-second",
		Actor:       "actor-x",
		Framework:   "",
		Reported:    "",
		Status:      StatusPendingAdjudication,
	}
	got := Dedupe([]Candidate{a, b})
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1 (merged by fingerprint)", len(got))
	}
	m := got[0]
	if m.Severity != SeverityCritical {
		t.Errorf("severity = %q, want critical (strongest wins)", m.Severity)
	}
	if m.Confidence != "critical" {
		t.Errorf("confidence = %q, want critical (follows winning severity)", m.Confidence)
	}
	if !reflect.DeepEqual(m.Sources, []string{"src-a", "src-b", "src-c"}) {
		t.Errorf("sources = %q, want [src-a src-b src-c] (union, deduped, sorted)", m.Sources)
	}
	// First non-empty value wins for descriptive fields, in input order.
	if m.Context != "ctx-first" {
		t.Errorf("context = %q, want ctx-first (first non-empty wins)", m.Context)
	}
	if m.Actor != "actor-x" {
		t.Errorf("actor = %q, want actor-x (first non-empty wins)", m.Actor)
	}
	if m.Framework != "artex" {
		t.Errorf("framework = %q, want artex (first non-empty wins)", m.Framework)
	}
	if m.Reported != "2026-12-01" {
		t.Errorf("reported = %q, want 2026-12-01 (first non-empty wins)", m.Reported)
	}
	if m.Value != "c2.evil.example" || m.Fingerprint != fp {
		t.Errorf("identity fields changed: value=%q fp=%q", m.Value, m.Fingerprint)
	}
}

func TestDedupeStrongerSeverityOnlyWhenStrictlyGreater(t *testing.T) {
	fp := Fingerprint("file_hash", "abc123")
	low := Candidate{
		Fingerprint: fp, IOCType: "file_hash", Value: "abc123",
		Severity: SeverityLow, Confidence: "low",
		Sources: []string{"s1"}, Status: StatusPendingAdjudication,
	}
	high := Candidate{
		Fingerprint: fp, IOCType: "file_hash", Value: "abc123",
		Severity: SeverityHigh, Confidence: "high",
		Sources: []string{"s2"}, Status: StatusPendingAdjudication,
	}
	// Order must not matter: strongest severity wins either way.
	for _, in := range [][]Candidate{{low, high}, {high, low}} {
		got := Dedupe(in)
		if len(got) != 1 {
			t.Fatalf("len = %d, want 1", len(got))
		}
		if got[0].Severity != SeverityHigh {
			t.Errorf("severity = %q, want high", got[0].Severity)
		}
		if got[0].Confidence != "high" {
			t.Errorf("confidence = %q, want high", got[0].Confidence)
		}
	}
}

func TestDedupeSortsByFingerprintAndKeepsDistinct(t *testing.T) {
	mk := func(typ, val string) Candidate {
		return Candidate{
			Fingerprint: Fingerprint(typ, val), IOCType: typ, Value: val,
			Sources: []string{"src"}, Status: StatusPendingAdjudication,
		}
	}
	in := []Candidate{
		mk("url", "https://z.example"),
		mk("infrastructure_ip", "8.8.8.8"),
		mk("infrastructure_domain", "aaa.example"),
	}
	got := Dedupe(in)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Fingerprint >= got[i].Fingerprint {
			t.Fatalf("output not strictly ascending at %d: %q >= %q", i, got[i-1].Fingerprint, got[i].Fingerprint)
		}
	}
	// Input order must not be mutated.
	if in[0].Value != "https://z.example" || in[1].Value != "8.8.8.8" || in[2].Value != "aaa.example" {
		t.Errorf("input reordered: %q %q %q", in[0].Value, in[1].Value, in[2].Value)
	}
}

func TestNormalizedSources(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{name: "nil", in: nil, want: []string{}},
		{name: "all empty", in: []string{"", ""}, want: []string{}},
		{name: "dedupe sort drop empties", in: []string{"b", "", "a", "b", "a"}, want: []string{"a", "b"}},
		{name: "single", in: []string{"only"}, want: []string{"only"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizedSources(tt.in)
			if got == nil {
				t.Fatal("normalizedSources returned nil, want non-nil slice")
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("normalizedSources(%q) = %q, want %q", tt.in, got, tt.want)
			}
			// Result must not alias the input slice.
			if tt.in != nil && len(tt.in) > 0 {
				orig := make([]string, len(tt.in))
				copy(orig, tt.in)
				if len(got) > 0 {
					got[0] = "MUTATED"
				}
				if !reflect.DeepEqual(tt.in, orig) {
					t.Errorf("input slice mutated through returned slice: %q", tt.in)
				}
			}
		})
	}
}
