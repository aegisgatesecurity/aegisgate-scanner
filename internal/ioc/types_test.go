// SPDX-License-Identifier: Apache-2.0

package ioc

import (
	"encoding/hex"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// TestSeverityRankOrdering pins the severity ranking used when merging
// duplicate candidates: the platform vocabulary orders
// critical > high > medium > low > info, and the empty string
// ("unspecified") plus unknown labels rank below every named severity.
func TestSeverityRankOrdering(t *testing.T) {
	cases := []struct {
		sev  Severity
		want int
	}{
		{SeverityCritical, 5},
		{SeverityHigh, 4},
		{SeverityMedium, 3},
		{SeverityLow, 2},
		{SeverityInfo, 1},
		{Severity(""), 0},
		{Severity("bogus"), 0},
	}
	for _, tc := range cases {
		if got := tc.sev.rank(); got != tc.want {
			t.Errorf("Severity(%q).rank() = %d, want %d", string(tc.sev), got, tc.want)
		}
	}

	// Strict total order across the named vocabulary.
	order := []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}
	for i := 1; i < len(order); i++ {
		if order[i-1].rank() <= order[i].rank() {
			t.Errorf("severity order violated: %q (rank %d) must outrank %q (rank %d)",
				string(order[i-1]), order[i-1].rank(), string(order[i]), order[i].rank())
		}
	}
}

// TestSeverityVocabularyAndString pins the wire vocabulary to the
// platform pkg/ioc strings and verifies String() round-trips.
func TestSeverityVocabularyAndString(t *testing.T) {
	named := map[Severity]string{
		SeverityCritical: "critical",
		SeverityHigh:     "high",
		SeverityMedium:   "medium",
		SeverityLow:      "low",
		SeverityInfo:     "info",
	}
	for sev, want := range named {
		if string(sev) != want {
			t.Errorf("severity constant = %q, want %q", string(sev), want)
		}
		if got := sev.String(); got != want {
			t.Errorf("Severity(%q).String() = %q, want %q", want, got, want)
		}
	}
	if got := Severity("").String(); got != "" {
		t.Errorf("Severity(\"\").String() = %q, want empty", got)
	}
	if StatusPendingAdjudication != "pending_adjudication" {
		t.Errorf("StatusPendingAdjudication = %q, want %q", StatusPendingAdjudication, "pending_adjudication")
	}
}

// TestMapIOCType pins the label-driven vocabulary mapping: known feed
// labels translate to scanner vocabulary (including the platform's exact
// infrastructure_ip / infrastructure_domain strings), everything else
// passes through trimmed with case preserved — the mapping is
// case-sensitive on exact labels by design (vocabulary.go's doc
// comment: unknown labels are adjudicated by the founder, not silently
// re-typed).
func TestMapIOCType(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"ipv4", "infrastructure_ip"},
		{"IPV4", "IPV4"},
		{"  ipv4  ", "infrastructure_ip"},
		{"Intel::ADDR", "infrastructure_ip"},
		{"IP Address", "infrastructure_ip"},
		{"ipv6", "ipv6"},
		{"Intel::ADDR6", "ipv6"},
		{"domain", "infrastructure_domain"},
		{"Domain", "infrastructure_domain"},
		{"Intel::DOMAIN", "infrastructure_domain"},
		{"Intel::SUBNET", "subnet"},
		{"Intel::FILE_HASH", "file_hash"},
		{"Intel::SOFTWARE", "user_agent"},
		{"Intel::URL", "url"},
		{"sha256", "sha256"},
		{"DOCKER_IMAGE", "DOCKER_IMAGE"},
		{"  unknown label  ", "unknown label"},
	}
	for _, tc := range cases {
		if got := mapIOCType(tc.in); got != tc.want {
			t.Errorf("mapIOCType(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestNormalizeValue pins value normalization: surrounding whitespace is
// trimmed, case is preserved (value case is part of the upstream
// fingerprint space), and defanged values pass through untouched.
func TestNormalizeValue(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{" \t\r\n ", ""},
		{"  1.2.3.4  ", "1.2.3.4"},
		{"  HTTP://Example.COM  ", "HTTP://Example.COM"},
		{"hxxp://example[.]com/path", "hxxp://example[.]com/path"},
		{"Example.COM", "Example.COM"},
	}
	for _, tc := range cases {
		if got := normalizeValue(tc.in); got != tc.want {
			t.Errorf("normalizeValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestNormalizeSeverity pins confidence-label mapping: only the known
// vocabulary maps through (case/whitespace insensitive); unknown or empty
// labels yield "" rather than an invented rank.
func TestNormalizeSeverity(t *testing.T) {
	cases := []struct{ in, want string }{
		{"critical", "critical"},
		{"Critical", "critical"},
		{"HIGH", "high"},
		{"  medium ", "medium"},
		{"low", "low"},
		{"info", "info"},
		{"", ""},
		{"   ", ""},
		{"urgent", ""},
		{"1", ""},
	}
	for _, tc := range cases {
		if got := normalizeSeverity(tc.in); got != tc.want {
			t.Errorf("normalizeSeverity(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestFingerprintGoldenVectors pins Fingerprint against externally
// computed sha256 digests (printf '<type>\000<value>' | sha256sum),
// proving the scheme is hex(sha256(IOCType + "\x00" + Value)) —
// byte-for-byte the platform ARTEX bundle generator's scheme.
func TestFingerprintGoldenVectors(t *testing.T) {
	cases := []struct{ iocType, value, want string }{
		{"", "", "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
		{"a", "b", "59b271ae1bbcb1d31d41929817f4b16fb439eb4f31520b5ad1d5ce98920a7138"},
		{"infrastructure_ip", "1.2.3.4", "d2263598430c67073bcb189a99f6cf0544bdd5d292b94c293f1848d45852347c"},
		{"infrastructure_domain", "example.com", "e184e261a33bef78f666f213e4f00a0670368d83f5ff7dbc4cdd585407a3e085"},
		{"sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			"0b3585cde81b4ce0ab38713b5ecd5e827ce836e860435f3128c81f8fee907fbe"},
	}
	for _, tc := range cases {
		if got := Fingerprint(tc.iocType, tc.value); got != tc.want {
			t.Errorf("Fingerprint(%q, %q) = %q, want %q", tc.iocType, tc.value, got, tc.want)
		}
	}
}

// TestFingerprintNULSeparatorPreventsBoundaryCollisions proves the NUL
// separator does its job: ("a","bc") and ("a\x00b","c") would concatenate
// to the same bytes without it, and must fingerprint differently.
func TestFingerprintNULSeparatorPreventsBoundaryCollisions(t *testing.T) {
	ab, aNullB := Fingerprint("a", "bc"), Fingerprint("a\x00b", "c")
	if ab != "40bb547d936bbd31318ee37ac8799e7ecbb22eda2651f65e3214bffb8ce97bb4" {
		t.Errorf("Fingerprint(\"a\", \"bc\") = %q, want 40bb547d...", ab)
	}
	if aNullB != "8badde10c760e9b702defb4b5e225de79c515b1d2a5cfb000e140f3c6fbb5629" {
		t.Errorf("Fingerprint(\"a\\x00b\", \"c\") = %q, want 8badde10...", aNullB)
	}
	if ab == aNullB {
		t.Error("boundary collision: Fingerprint(\"a\",\"bc\") == Fingerprint(\"a\\x00b\",\"c\")")
	}
}

// TestFingerprintProperties pins the observable contract of Fingerprint:
// deterministic, 64-char lowercase hex, and sensitive to both the type
// and the value (including value case).
func TestFingerprintProperties(t *testing.T) {
	fp := Fingerprint("t", "v")
	if fp != Fingerprint("t", "v") {
		t.Error("Fingerprint is not deterministic")
	}
	if len(fp) != 64 {
		t.Errorf("len(Fingerprint) = %d, want 64", len(fp))
	}
	if _, err := hex.DecodeString(fp); err != nil {
		t.Errorf("Fingerprint is not valid hex: %v", err)
	}
	if fp != strings.ToLower(fp) {
		t.Errorf("Fingerprint is not lowercase hex: %q", fp)
	}
	if Fingerprint("t", "v") == Fingerprint("t", "V") {
		t.Error("Fingerprint ignores value case")
	}
	if Fingerprint("a", "b") == Fingerprint("b", "a") {
		t.Error("Fingerprint ignores type/value order")
	}
}

// TestCandidateJSONWireShape pins the Candidate wire shape the founder
// adjudication tooling consumes: exact JSON key sets for a fully populated
// candidate and for one with only the required fields, plus the
// omitempty behaviour of the optional fields.
func TestCandidateJSONWireShape(t *testing.T) {
	full := Candidate{
		Fingerprint: "fp",
		IOCType:     "infrastructure_ip",
		Severity:    SeverityHigh,
		Value:       "1.2.3.4",
		Sources:     []string{"src-a", "src-b"},
		Confidence:  "high",
		Context:     "ctx",
		Actor:       "actor-x",
		Framework:   "artex",
		Reported:    "2026-12-05",
		Status:      StatusPendingAdjudication,
	}
	data, err := json.Marshal(full)
	if err != nil {
		t.Fatalf("marshal full candidate: %v", err)
	}
	wantFull := []string{"actor", "confidence", "context", "fingerprint", "framework",
		"iocType", "reported", "severity", "sources", "status", "value"}
	if got := sortedJSONKeys(data); !reflect.DeepEqual(got, wantFull) {
		t.Errorf("full candidate JSON keys = %v, want %v", got, wantFull)
	}
	if !strings.Contains(string(data), `"severity":"high"`) {
		t.Errorf("full candidate JSON missing severity value: %s", data)
	}

	minimal := Candidate{
		Fingerprint: "fp",
		IOCType:     "sha256",
		Value:       "abc",
		Sources:     []string{},
		Status:      StatusPendingAdjudication,
	}
	data, err = json.Marshal(minimal)
	if err != nil {
		t.Fatalf("marshal minimal candidate: %v", err)
	}
	wantMinimal := []string{"fingerprint", "iocType", "sources", "status", "value"}
	if got := sortedJSONKeys(data); !reflect.DeepEqual(got, wantMinimal) {
		t.Errorf("minimal candidate JSON keys = %v, want %v", got, wantMinimal)
	}
	if !strings.Contains(string(data), `"sources":[]`) {
		t.Errorf("minimal candidate JSON must encode empty sources as [], got: %s", data)
	}
}

// TestCandidateBundleJSONWireShape pins the CandidateBundle wire shape:
// bundleId, instanceId, issuedAt, count, status, candidates.
func TestCandidateBundleJSONWireShape(t *testing.T) {
	b := CandidateBundle{
		BundleID:   "bundle-1",
		InstanceID: "instance-1",
		IssuedAt:   "2026-12-09T00:00:00Z",
		Count:      1,
		Status:     StatusPendingAdjudication,
		Candidates: []Candidate{{Fingerprint: "fp", IOCType: "t", Value: "v", Sources: []string{"s"}, Status: StatusPendingAdjudication}},
	}
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	want := []string{"bundleId", "candidates", "count", "instanceId", "issuedAt", "status"}
	if got := sortedJSONKeys(data); !reflect.DeepEqual(got, want) {
		t.Errorf("bundle JSON keys = %v, want %v", got, want)
	}
}

// sortedJSONKeys returns the top-level JSON object keys, sorted.
func sortedJSONKeys(data []byte) []string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		panic(err) // only called with marshal output
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
