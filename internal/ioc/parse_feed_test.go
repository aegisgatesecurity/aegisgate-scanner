package ioc

import (
	"os"
	"strings"
	"testing"
)

// testdata paths (fixtures are committed alongside this package).
const (
	indicatorsFixture = "testdata/indicators-artex.csv"
	ic3Fixture        = "testdata/ic3-261113.csv"
	approvedFixture   = "testdata/platform-approved-artex.txt"
)

func openFixture(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open fixture %s: %v", path, err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// ---------------------------------------------------------------------------
// ParseIndicatorsCSV
// ---------------------------------------------------------------------------

func TestParseIndicatorsCSVArtexFixture(t *testing.T) {
	f := openFixture(t, indicatorsFixture)
	cands, err := ParseIndicatorsCSV(f, "artex")
	if err != nil {
		t.Fatalf("ParseIndicatorsCSV: %v", err)
	}

	// Every one of the 351 fixture rows carries "artex" as a framework
	// token, so the token filter keeps them all.
	if len(cands) != 351 {
		t.Fatalf("candidate count = %d, want 351", len(cands))
	}

	// Type distribution after label-driven mapping. The committed
	// mapIOCType maps "ipv4" -> infrastructure_ip and "domain" ->
	// infrastructure_domain; everything else passes through trimmed.
	typeCounts := map[string]int{}
	for _, c := range cands {
		typeCounts[c.IOCType]++
	}
	wantCounts := map[string]int{
		"infrastructure_ip":     204,
		"infrastructure_domain": 24,
		"string":                50,
		"user_agent":            29,
		"file_name":             9,
		"sha256":                8,
		"url":                   7,
		"uri_string":            5,
		"favicon_mmh3":          4,
		"docker_image":          4,
		"port":                  2,
		"http_header":           2,
		"file_path":             2,
		"account_name":          1,
	}
	if len(typeCounts) != len(wantCounts) {
		t.Errorf("type vocabulary size = %d (%v), want %d", len(typeCounts), typeCounts, len(wantCounts))
	}
	for typ, want := range wantCounts {
		if typeCounts[typ] != want {
			t.Errorf("type %q count = %d, want %d", typ, typeCounts[typ], want)
		}
	}

	// Invariants that must hold for every candidate.
	for i, c := range cands {
		if c.Status != StatusPendingAdjudication {
			t.Errorf("candidate %d status = %q, want %q", i, c.Status, StatusPendingAdjudication)
		}
		if c.Value == "" {
			t.Errorf("candidate %d has empty value", i)
		}
		if got := Fingerprint(c.IOCType, c.Value); got != c.Fingerprint {
			t.Errorf("candidate %d fingerprint mismatch", i)
		}
		if !HasFrameworkToken(c.Framework, "artex") {
			t.Errorf("candidate %d framework %q lacks artex token", i, c.Framework)
		}
		switch c.Severity {
		case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo, "":
		default:
			t.Errorf("candidate %d severity %q not in vocabulary", i, c.Severity)
		}
		// Confidence must survive raw (trimmed) onto the candidate.
		if c.Confidence != strings.TrimSpace(c.Confidence) {
			t.Errorf("candidate %d confidence not trimmed", i)
		}
	}

	// The known data quirk: the 2026-12-08 snapshot labels the CIDR
	// 92.255.57.0/24 as "ipv4". The mapping is label-driven, so the
	// candidate keeps type infrastructure_ip and the value untouched —
	// the mislabel stays visible for founder adjudication.
	var cidr *Candidate
	for i := range cands {
		if cands[i].Value == "92.255.57.0/24" {
			cidr = &cands[i]
			break
		}
	}
	if cidr == nil {
		t.Fatalf("CIDR 92.255.57.0/24 row missing from fixture parse")
	}
	if cidr.IOCType != "infrastructure_ip" {
		t.Errorf("CIDR row type = %q, want infrastructure_ip (label-driven, not shape-driven)", cidr.IOCType)
	}
	if cidr.Severity != SeverityMedium {
		t.Errorf("CIDR row severity = %q, want medium (fixture confidence)", cidr.Severity)
	}

	// Spot-check a high-confidence user_agent row end to end.
	var ua *Candidate
	for i := range cands {
		if cands[i].Value == "artex-readonly/1.0" {
			ua = &cands[i]
			break
		}
	}
	if ua == nil {
		t.Fatalf("artex-readonly/1.0 row missing")
	}
	if ua.IOCType != "user_agent" || ua.Severity != SeverityHigh {
		t.Errorf("user_agent row: type=%q severity=%q, want user_agent/high", ua.IOCType, ua.Severity)
	}
	if ua.Sources == nil || len(ua.Sources) != 1 || ua.Sources[0] != "Datadog Security Labs" {
		t.Errorf("user_agent row sources = %v, want [Datadog Security Labs]", ua.Sources)
	}
	if ua.Reported != "2026-11-09" {
		t.Errorf("user_agent row reported = %q, want 2026-11-09", ua.Reported)
	}
}

func TestParseIndicatorsCSVFrameworkFilter(t *testing.T) {
	f := openFixture(t, indicatorsFixture)

	// Empty token keeps every row.
	all, err := ParseIndicatorsCSV(f, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 351 {
		t.Errorf("empty framework filter: %d candidates, want 351", len(all))
	}

	// Compound tag "artex pentagi" (3 rows) matches the "artex" token and
	// the "pentagi" token, but not an unrelated token.
	f2 := openFixture(t, indicatorsFixture)
	pentagi, err := ParseIndicatorsCSV(f2, "pentagi")
	if err != nil {
		t.Fatal(err)
	}
	if len(pentagi) != 3 {
		t.Errorf("pentagi filter: %d candidates, want 3", len(pentagi))
	}
	for _, c := range pentagi {
		if !HasFrameworkToken(c.Framework, "artex") {
			t.Errorf("pentagi-filtered row framework %q lacks artex", c.Framework)
		}
	}

	f3 := openFixture(t, indicatorsFixture)
	none, err := ParseIndicatorsCSV(f3, "definitely-not-a-framework")
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Errorf("unknown framework filter: %d candidates, want 0", len(none))
	}
}

func TestParseIndicatorsCSVMissingRequiredColumn(t *testing.T) {
	in := strings.NewReader("type,value\nipv4,8.8.8.8\n")
	_, err := ParseIndicatorsCSV(in, "")
	if err == nil {
		t.Fatal("error = nil, want missing-column error")
	}
	if !strings.Contains(err.Error(), "missing required column") {
		t.Errorf("error = %v, want missing required column", err)
	}
}

func TestParseIndicatorsCSVHeaderCaseAndOrder(t *testing.T) {
	// Header names are matched case-insensitively and by name, not position.
	in := strings.NewReader("Framework,Value,TYPE,confidence,source\nartex,8.8.8.8,ipv4,high,src\n")
	cands, err := ParseIndicatorsCSV(in, "artex")
	if err != nil {
		t.Fatalf("ParseIndicatorsCSV: %v", err)
	}
	if len(cands) != 1 {
		t.Fatalf("candidates = %d, want 1", len(cands))
	}
	c := cands[0]
	if c.IOCType != "infrastructure_ip" || c.Value != "8.8.8.8" || c.Severity != SeverityHigh {
		t.Errorf("candidate = %+v", c)
	}
}

// ---------------------------------------------------------------------------
// ParseIC3CSV
// ---------------------------------------------------------------------------

func TestParseIC3CSVFixture(t *testing.T) {
	f := openFixture(t, ic3Fixture)
	cands, err := ParseIC3CSV(f, "IC3 flash advisory 2026-11-13")
	if err != nil {
		t.Fatalf("ParseIC3CSV: %v", err)
	}

	// The fixture holds 24 "IP Address" rows, 1 "Domain" row and 4
	// "Outbound API calls" rows, plus one empty row and one prose row
	// that must be skipped.
	if len(cands) != 29 {
		t.Fatalf("candidate count = %d, want 29", len(cands))
	}
	ipCount, domainCount := 0, 0
	values := map[string]bool{}
	for i, c := range cands {
		if c.Status != StatusPendingAdjudication {
			t.Errorf("candidate %d status = %q", i, c.Status)
		}
		if c.Severity != "" {
			t.Errorf("candidate %d severity = %q, want empty (IC3 has no confidence)", i, c.Severity)
		}
		if len(c.Sources) != 1 || c.Sources[0] != "IC3 flash advisory 2026-11-13" {
			t.Errorf("candidate %d sources = %v", i, c.Sources)
		}
		if got := Fingerprint(c.IOCType, c.Value); got != c.Fingerprint {
			t.Errorf("candidate %d fingerprint mismatch", i)
		}
		switch c.IOCType {
		case "infrastructure_ip":
			ipCount++
		case "infrastructure_domain":
			domainCount++
		default:
			t.Errorf("candidate %d unexpected type %q", i, c.IOCType)
		}
		values[c.Value] = true
	}
	if ipCount != 24 {
		t.Errorf("infrastructure_ip count = %d, want 24", ipCount)
	}
	if domainCount != 5 {
		t.Errorf("infrastructure_domain count = %d, want 5", domainCount)
	}
	// The prose row must not have become a candidate, and the known
	// domains must be present.
	for _, want := range []string{"xcai.pro", "api.anthropic.com", "api.deepseek.com", "open.bigmodel.cn", "api.x.ai", "38.244.50.120"} {
		if !values[want] {
			t.Errorf("expected value %q missing from parsed candidates", want)
		}
	}
	if values["The artifacts contained in this spreadsheet should not be considered standalone indicators of ARTEX activity. Several entries represent artifacts that may be useful when correlated with other findings. Individual artifacts may be observed in legitimate environments. Organizations should evaluate multiple indicators in context."] {
		t.Errorf("prose row leaked into candidates")
	}
}

func TestParseIC3CSVDefaultSourceLabel(t *testing.T) {
	f := openFixture(t, ic3Fixture)
	cands, err := ParseIC3CSV(f, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) == 0 {
		t.Fatal("no candidates")
	}
	for i, c := range cands {
		if len(c.Sources) != 1 || c.Sources[0] != "IC3" {
			t.Errorf("candidate %d sources = %v, want [IC3]", i, c.Sources)
			break
		}
	}
}

func TestParseIC3CSVMissingRequiredColumn(t *testing.T) {
	in := strings.NewReader("Value\n8.8.8.8\n")
	_, err := ParseIC3CSV(in, "")
	if err == nil || !strings.Contains(err.Error(), "missing required column") {
		t.Errorf("error = %v, want missing required column", err)
	}
}

func TestNormalizeIC3Description(t *testing.T) {
	tests := []struct{ in, want string }{
		{"IP Address", "infrastructure_ip"},
		{"ip address", "infrastructure_ip"},
		{"IP", "infrastructure_ip"},
		{"Domain", "infrastructure_domain"},
		{"domain", "infrastructure_domain"},
		{"FQDN", "infrastructure_domain"},
		{"Outbound API call", "infrastructure_domain"},
		{"Outbound API calls", "infrastructure_domain"},
		{"  IP Address  ", "infrastructure_ip"},
		{"Some Unknown Label", "some unknown label"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := NormalizeIC3Description(tt.in); got != tt.want {
			t.Errorf("NormalizeIC3Description(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestHasFrameworkToken(t *testing.T) {
	tests := []struct {
		framework, token string
		want             bool
	}{
		{"artex", "artex", true},
		{"artex", "ARTEx", true},
		{"artex pentagi", "pentagi", true},
		{"artex pentagi", "artex", true},
		{"artex pentagi", "penta", false}, // token match, not substring
		{"", "artex", false},
		{"artex", "", false},
		{"other", "artex", false},
	}
	for _, tt := range tests {
		if got := HasFrameworkToken(tt.framework, tt.token); got != tt.want {
			t.Errorf("HasFrameworkToken(%q, %q) = %v, want %v", tt.framework, tt.token, got, tt.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Fingerprint cross-check against the founder-approved platform ARTEX bundle
// ---------------------------------------------------------------------------

func TestFingerprintMatchesPlatformApprovedBundle(t *testing.T) {
	// platform-approved-artex.txt is a point-in-time reference copy of the
	// founder-approved platform ARTEX bundle source (out of fence, read-only).
	// Every approved fingerprint must equal our Fingerprint(iocType, value):
	// this pins the candidate fingerprint scheme byte-for-byte to the
	// platform ARTEX generator, so a candidate and an approved attestation
	// for the same logical IOC share a fingerprint.
	data, err := os.ReadFile(approvedFixture)
	if err != nil {
		t.Fatal(err)
	}

	lines := 0
	approvedFP := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			t.Fatalf("approved line has %d tab fields, want 3: %q", len(fields), line)
		}
		typ, value, fp := fields[0], fields[1], fields[2]
		if got := Fingerprint(typ, value); got != fp {
			t.Errorf("approved %s/%s: fingerprint %s != computed %s", typ, value, fp, got)
		}
		approvedFP[fp] = true
		lines++
	}
	if lines != 15 {
		t.Errorf("approved entries = %d, want 15", lines)
	}

	// The IC3 fixture must produce candidates whose fingerprints include
	// every approved fingerprint for the IOCs it covers (all 15 approved
	// entries appear in the IC3 fixture).
	ic3f := openFixture(t, ic3Fixture)
	cands, err := ParseIC3CSV(ic3f, "test")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, c := range cands {
		have[c.Fingerprint] = true
	}
	missing := 0
	for fp := range approvedFP {
		if !have[fp] {
			missing++
		}
	}
	if missing != 0 {
		t.Errorf("%d approved fingerprints missing from IC3 parse", missing)
	}
}
