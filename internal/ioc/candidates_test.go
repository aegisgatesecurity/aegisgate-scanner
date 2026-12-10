package ioc

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// ---------------------------------------------------------------------------
// Parser tests
// ---------------------------------------------------------------------------

func TestParseCandidateBundleRoundTrip(t *testing.T) {
	// A bundle produced by NewCandidateBundle must survive a parse round trip
	// byte-for-byte. This pins the wire format the schema documents.
	b := testBundle(t)
	data, err := b.JSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCandidateBundle(data)
	if err != nil {
		t.Fatalf("ParseCandidateBundle: %v", err)
	}
	if parsed.BundleID != b.BundleID || parsed.InstanceID != b.InstanceID ||
		parsed.IssuedAt != b.IssuedAt || parsed.Count != b.Count ||
		parsed.Status != b.Status {
		t.Errorf("round trip changed envelope: got %+v, want %+v", parsed, b)
	}
	if !reflect.DeepEqual(parsed.Candidates, b.Candidates) {
		t.Errorf("round trip changed candidates:\n got %+v\nwant %+v", parsed.Candidates, b.Candidates)
	}
	again, err := parsed.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(data) {
		t.Errorf("re-encoded bytes differ from original")
	}
}

func TestParseCandidateBundleRoundTripEmptySources(t *testing.T) {
	// A candidate with no sources must encode "sources": [] and decode back
	// to a non-nil empty slice (stable re-encoding), never "sources": null.
	c := Candidate{
		Fingerprint: Fingerprint("infrastructure_ip", "8.8.8.8"),
		IOCType:     "infrastructure_ip",
		Value:       "8.8.8.8",
		Sources:     nil,
		Status:      StatusPendingAdjudication,
	}
	b, err := NewCandidateBundle("inst", time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	data, err := b.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"sources": []`) {
		t.Errorf("empty sources must encode as [], not null/omitted:\n%s", data)
	}
	parsed, err := ParseCandidateBundle(data)
	if err != nil {
		t.Fatalf("ParseCandidateBundle: %v", err)
	}
	if parsed.Candidates[0].Sources == nil {
		t.Errorf("decoded sources is nil, want non-nil empty slice")
	}
	again, err := parsed.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(data) {
		t.Errorf("re-encode not byte-stable:\n got: %s\nwant: %s", again, data)
	}
}

func TestParseCandidateBundleRejectsInvalid(t *testing.T) {
	good := pendingTestCandidate("infrastructure_ip", "8.8.8.8", SeverityHigh)
	goodJSON := mustMarshalCandidate(t, good)
	goodFP := bundleID([]Candidate{good})
	envelope := envelopeJSON(t, goodFP, "inst-1", "2026-12-10T00:00:00Z", 1, StatusPendingAdjudication, "["+goodJSON+"]")

	// Mutations of the valid envelope, each expected to fail with a substring.
	tests := []struct {
		name   string
		mutate func(m map[string]any)
		raw    string // set instead of mutate for string-level cases
		want   string
	}{
		{name: "empty input", raw: "", want: "decode candidate bundle"},
		{name: "malformed JSON", raw: "{", want: "decode candidate bundle"},
		{name: "trailing data", raw: envelope + " {}", want: "trailing data"},
		{name: "unknown bundle field", mutate: func(m map[string]any) { m["extra"] = true }, want: "unknown field"},
		{name: "unknown candidate field", mutate: func(m map[string]any) {
			cands := m["candidates"].([]any)
			cands[0].(map[string]any)["extra"] = true
		}, want: "unknown field"},
		{name: "bundle status approved", mutate: func(m map[string]any) { m["status"] = "approved" }, want: "pending_adjudication"},
		{name: "candidate status approved", mutate: func(m map[string]any) {
			cands := m["candidates"].([]any)
			cands[0].(map[string]any)["status"] = "approved"
		}, want: "status is"},
		{name: "empty instance ID", mutate: func(m map[string]any) { m["instanceId"] = "" }, want: "instance ID is required"},
		{name: "malformed issuedAt", mutate: func(m map[string]any) { m["issuedAt"] = "2026-13-45" }, want: "not RFC3339"},
		{name: "count too high", mutate: func(m map[string]any) { m["count"] = float64(5) }, want: "does not match"},
		{name: "negative count", mutate: func(m map[string]any) { m["count"] = float64(-1) }, want: "is negative"},
		{name: "empty value", mutate: func(m map[string]any) {
			cands := m["candidates"].([]any)
			c := cands[0].(map[string]any)
			c["value"] = ""
			c["fingerprint"] = Fingerprint("infrastructure_ip", "")
		}, want: "value is empty"},
		{name: "fingerprint mismatch", mutate: func(m map[string]any) {
			cands := m["candidates"].([]any)
			cands[0].(map[string]any)["fingerprint"] = Fingerprint("infrastructure_ip", "9.9.9.9")
		}, want: "fingerprint does not match"},
		{name: "severity not in vocabulary", mutate: func(m map[string]any) {
			cands := m["candidates"].([]any)
			cands[0].(map[string]any)["severity"] = "urgent"
		}, want: "not in the vocabulary"},
		{name: "bundleId mismatch", mutate: func(m map[string]any) { m["bundleId"] = strings.Repeat("0", 64) }, want: "does not match computed"},
		{name: "duplicate fingerprints", mutate: func(m map[string]any) {
			cands := m["candidates"].([]any)
			dup := make(map[string]any, len(cands[0].(map[string]any)))
			for k, v := range cands[0].(map[string]any) {
				dup[k] = v
			}
			m["candidates"] = []any{cands[0], dup}
			m["count"] = float64(2)
		}, want: "sorted by fingerprint with no duplicates"},
		{name: "unsorted fingerprints", mutate: func(m map[string]any) {
			other := pendingTestCandidate("infrastructure_domain", "aaa.example", SeverityInfo)
			// Force descending fingerprint order deterministically: put the
			// larger fingerprint first.
			first, second := good, other
			if first.Fingerprint < second.Fingerprint {
				first, second = second, first
			}
			firstJSON := mustMarshalCandidate(t, first)
			secondJSON := mustMarshalCandidate(t, second)
			m["candidates"] = []any{
				jsonRaw(t, "["+firstJSON+","+secondJSON+"]")[0],
				jsonRaw(t, "["+firstJSON+","+secondJSON+"]")[1],
			}
			m["count"] = float64(2)
		}, want: "sorted by fingerprint with no duplicates"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var data []byte
			if tt.mutate == nil {
				// String-level case (may be empty input).
				data = []byte(tt.raw)
			} else {
				var m map[string]any
				if err := json.Unmarshal([]byte(envelope), &m); err != nil {
					t.Fatalf("test setup: %v", err)
				}
				tt.mutate(m)
				var err error
				data, err = json.Marshal(m)
				if err != nil {
					t.Fatalf("test setup: %v", err)
				}
			}
			_, err := ParseCandidateBundle(data)
			if err == nil {
				t.Fatalf("ParseCandidateBundle error = nil, want error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestParseCandidateBundleAcceptsEmptyCandidateSet(t *testing.T) {
	b, err := NewCandidateBundle("inst-empty", time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := b.JSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCandidateBundle(data)
	if err != nil {
		t.Fatalf("ParseCandidateBundle on empty bundle: %v", err)
	}
	if parsed.Count != 0 || len(parsed.Candidates) != 0 {
		t.Errorf("parsed empty bundle: count=%d len=%d", parsed.Count, len(parsed.Candidates))
	}
}

func TestParseCandidateBundleFileRoundTrip(t *testing.T) {
	b := testBundle(t)
	out := filepath.Join(t.TempDir(), "candidates.json")
	if err := b.WriteJSONFile(out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCandidateBundle(data)
	if err != nil {
		t.Fatalf("ParseCandidateBundle on written file: %v", err)
	}
	if parsed.BundleID != b.BundleID {
		t.Errorf("bundleID mismatch after file round trip")
	}
}

// pendingTestCandidate builds a valid pending candidate for parser tests.
func pendingTestCandidate(typ, value string, sev Severity) Candidate {
	return Candidate{
		Fingerprint: Fingerprint(typ, value),
		IOCType:     typ,
		Severity:    sev,
		Value:       value,
		Sources:     []string{"src"},
		Status:      StatusPendingAdjudication,
	}
}

func mustMarshalCandidate(t *testing.T, c Candidate) string {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func envelopeJSON(t *testing.T, bundleID, instanceID, issuedAt string, count int, status, candidates string) string {
	t.Helper()
	return fmt.Sprintf(`{"bundleId":%q,"instanceId":%q,"issuedAt":%q,"count":%d,"status":%q,"candidates":%s}`,
		bundleID, instanceID, issuedAt, count, status, candidates)
}

// jsonRaw unmarshals a JSON array string into []any for test mutations.
func jsonRaw(t *testing.T, s string) []any {
	t.Helper()
	var v []any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("test setup: %v", err)
	}
	return v
}

// ---------------------------------------------------------------------------
// Schema binding tests: the JSON Schema document must describe exactly the
// format the Go code produces, and a minimal validator built here enforces it.
// ---------------------------------------------------------------------------

var supportedSchemaKeywords = map[string]bool{
	"$schema": true, "$id": true, "$defs": true, "title": true, "description": true,
	"type": true, "required": true, "properties": true, "additionalProperties": true,
	"items": true, "$ref": true, "enum": true, "const": true, "pattern": true,
	"minLength": true, "minimum": true, "uniqueItems": true, "format": true,
}

func loadSchemaDocument(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("schema", "candidate-bundle.schema.json"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal schema: %v", err)
	}
	return doc
}

func TestSchemaDocumentStructure(t *testing.T) {
	doc := loadSchemaDocument(t)

	props, ok := doc["properties"].(map[string]any)
	if !ok {
		t.Fatalf("schema properties missing")
	}
	if doc["additionalProperties"] != false {
		t.Errorf("top-level additionalProperties = %v, want false", doc["additionalProperties"])
	}

	// Top-level required == the CandidateBundle wire keys.
	got := sortedStrings(stringSlice(t, doc["required"]))
	want := sortedStrings([]string{"bundleId", "candidates", "count", "instanceId", "issuedAt", "status"})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("top-level required = %v, want %v", got, want)
	}

	// Bundle status is pinned to pending_adjudication.
	statusSchema, ok := props["status"].(map[string]any)
	if !ok || statusSchema["const"] != StatusPendingAdjudication {
		t.Errorf("status const = %v, want %q", statusSchema["const"], StatusPendingAdjudication)
	}

	// candidates -> $defs/candidate.
	items, ok := props["candidates"].(map[string]any)["items"].(map[string]any)
	if !ok || items["$ref"] != "#/$defs/candidate" {
		t.Fatalf("candidates items $ref = %v, want #/$defs/candidate", items)
	}
	cand, ok := doc["$defs"].(map[string]any)["candidate"].(map[string]any)
	if !ok {
		t.Fatalf("$defs/candidate missing")
	}
	if cand["additionalProperties"] != false {
		t.Errorf("candidate additionalProperties = %v, want false", cand["additionalProperties"])
	}
	got = sortedStrings(stringSlice(t, cand["required"]))
	want = sortedStrings([]string{"fingerprint", "iocType", "sources", "status", "value"})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("candidate required = %v, want %v", got, want)
	}

	candProps, ok := cand["properties"].(map[string]any)
	if !ok {
		t.Fatalf("candidate properties missing")
	}

	// Severity enum == the scanner severity vocabulary.
	enum := stringSlice(t, candProps["severity"].(map[string]any)["enum"])
	sort.Strings(enum)
	wantSev := sortedStrings([]string{
		string(SeverityCritical), string(SeverityHigh), string(SeverityMedium),
		string(SeverityLow), string(SeverityInfo),
	})
	if !reflect.DeepEqual(enum, wantSev) {
		t.Errorf("severity enum = %v, want %v", enum, wantSev)
	}

	// Fingerprint/bundleId patterns match real 64-hex identities.
	pat := candProps["fingerprint"].(map[string]any)["pattern"].(string)
	re := regexp.MustCompile(pat)
	if !re.MatchString(Fingerprint("infrastructure_ip", "8.8.8.8")) {
		t.Errorf("fingerprint pattern %q does not match a real fingerprint", pat)
	}
	bundlePat := props["bundleId"].(map[string]any)["pattern"].(string)
	if !regexp.MustCompile(bundlePat).MatchString(testBundle(t).BundleID) {
		t.Errorf("bundleId pattern %q does not match a real bundleId", bundlePat)
	}

	// Numeric/length constraints exist where the parser enforces them.
	if min := candProps["value"].(map[string]any)["minLength"]; min != float64(1) {
		t.Errorf("value minLength = %v, want 1", min)
	}
	if min := props["instanceId"].(map[string]any)["minLength"]; min != float64(1) {
		t.Errorf("instanceId minLength = %v, want 1", min)
	}
	if min := props["count"].(map[string]any)["minimum"]; min != float64(0) {
		t.Errorf("count minimum = %v, want 0", min)
	}
	sources := candProps["sources"].(map[string]any)
	if sources["uniqueItems"] != true {
		t.Errorf("sources uniqueItems = %v, want true", sources["uniqueItems"])
	}
	if fmt.Sprintf("%v", sources["items"]) != "map[string]interface {}" {
		// items must be an object schema with type string
		itemSchema, ok := sources["items"].(map[string]any)
		if !ok || itemSchema["type"] != "string" {
			t.Errorf("sources items type = %v, want string", sources["items"])
		}
	}
	if fmt.Sprintf("%v", props["issuedAt"].(map[string]any)["format"]) != "date-time" {
		t.Errorf("issuedAt format = %v, want date-time", props["issuedAt"].(map[string]any)["format"])
	}
}

func TestSchemaKeywordsAllSupported(t *testing.T) {
	doc := loadSchemaDocument(t)
	used := map[string]bool{}
	collectSchemaKeywords(doc, used)
	for kw := range used {
		if !supportedSchemaKeywords[kw] {
			t.Errorf("schema uses keyword %q that the test validator does not support — extend supportedSchemaKeywords", kw)
		}
	}
}

// collectSchemaKeywords records every keyword used in schema positions
// (root, properties values, $defs values, items) — not property names.
func collectSchemaKeywords(schema map[string]any, used map[string]bool) {
	for k, v := range schema {
		used[k] = true
		switch k {
		case "properties", "$defs":
			if sub, ok := v.(map[string]any); ok {
				for _, child := range sub {
					if childSchema, ok := child.(map[string]any); ok {
						collectSchemaKeywords(childSchema, used)
					}
				}
			}
		case "items":
			if childSchema, ok := v.(map[string]any); ok {
				collectSchemaKeywords(childSchema, used)
			}
		}
	}
}

func TestSchemaValidationAcceptsGeneratedBundles(t *testing.T) {
	doc := loadSchemaDocument(t)

	valid := func(t *testing.T, b *CandidateBundle) {
		t.Helper()
		data, err := b.JSON()
		if err != nil {
			t.Fatal(err)
		}
		var value any
		if err := json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		if errs := validateSchemaValue(value, doc, doc, "$"); len(errs) != 0 {
			t.Errorf("valid bundle rejected by schema validator: %v", errs)
		}
	}

	valid(t, testBundle(t))

	empty, err := NewCandidateBundle("inst-empty", time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatal(err)
	}
	valid(t, empty)

	multi, err := NewCandidateBundle("inst-multi", time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), []Candidate{
		pendingTestCandidate("infrastructure_ip", "8.8.8.8", SeverityHigh),
		pendingTestCandidate("infrastructure_domain", "c2.evil.example", SeverityCritical),
		pendingTestCandidate("url", "https://evil.example/x", SeverityInfo),
	})
	if err != nil {
		t.Fatal(err)
	}
	valid(t, multi)
}

func TestSchemaValidationRejectsInvalidSamples(t *testing.T) {
	doc := loadSchemaDocument(t)
	base := testBundle(t)
	baseJSON, err := base.JSON()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{name: "severity outside vocabulary", mutate: func(m map[string]any) {
			cand := firstCandidate(t, m)
			cand["severity"] = "urgent"
		}, want: "not in enum"},
		{name: "count is a string", mutate: func(m map[string]any) { m["count"] = "1" }, want: "type"},
		{name: "count negative", mutate: func(m map[string]any) { m["count"] = float64(-1) }, want: "minimum"},
		{name: "missing sources", mutate: func(m map[string]any) {
			delete(firstCandidate(t, m), "sources")
		}, want: "missing required property"},
		{name: "additional bundle property", mutate: func(m map[string]any) { m["extra"] = true }, want: "additional property"},
		{name: "additional candidate property", mutate: func(m map[string]any) {
			firstCandidate(t, m)["extra"] = true
		}, want: "additional property"},
		{name: "bundleId not hex", mutate: func(m map[string]any) { m["bundleId"] = "XYZ" }, want: "pattern"},
		{name: "duplicate sources", mutate: func(m map[string]any) {
			firstCandidate(t, m)["sources"] = []any{"a", "a"}
		}, want: "duplicate item"},
		{name: "empty value", mutate: func(m map[string]any) { firstCandidate(t, m)["value"] = "" }, want: "minLength"},
		{name: "empty instanceId", mutate: func(m map[string]any) { m["instanceId"] = "" }, want: "minLength"},
		{name: "issuedAt not date-time", mutate: func(m map[string]any) { m["issuedAt"] = "not-a-date" }, want: "date-time"},
		{name: "bundle status approved", mutate: func(m map[string]any) { m["status"] = "approved" }, want: "const"},
		{name: "candidate status approved", mutate: func(m map[string]any) {
			firstCandidate(t, m)["status"] = "approved"
		}, want: "const"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(baseJSON, &m); err != nil {
				t.Fatalf("test setup: %v", err)
			}
			tt.mutate(m)
			errs := validateSchemaValue(m, doc, doc, "$")
			if len(errs) == 0 {
				t.Fatalf("schema validator accepted invalid document; want error containing %q", tt.want)
			}
			joined := strings.Join(errs, "; ")
			if !strings.Contains(joined, tt.want) {
				t.Errorf("errors = %q, want one containing %q", joined, tt.want)
			}
		})
	}
}

func firstCandidate(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	cands, ok := m["candidates"].([]any)
	if !ok || len(cands) == 0 {
		t.Fatalf("test setup: candidates missing or empty")
	}
	cand, ok := cands[0].(map[string]any)
	if !ok {
		t.Fatalf("test setup: first candidate is not an object")
	}
	return cand
}

// ---------------------------------------------------------------------------
// Minimal JSON Schema validator (test-only). It supports exactly the keywords
// used by schema/candidate-bundle.schema.json; TestSchemaKeywordsAllSupported
// fails if the schema ever uses a keyword this validator does not understand.
// ---------------------------------------------------------------------------

func validateSchemaValue(value any, schema map[string]any, root map[string]any, path string) []string {
	var errs []string
	addf := func(format string, args ...any) {
		errs = append(errs, path+": "+fmt.Sprintf(format, args...))
	}

	if ref, ok := schema["$ref"].(string); ok {
		resolved, ok := resolveSchemaRef(ref, root)
		if !ok {
			addf("unresolved $ref %q", ref)
			return errs
		}
		return validateSchemaValue(value, resolved, root, path)
	}

	if typ, ok := schema["type"].(string); ok {
		if !matchesSchemaType(value, typ) {
			addf("type %q does not match value (%T)", typ, value)
			return errs
		}
	}

	if c, exists := schema["const"]; exists {
		if !reflect.DeepEqual(value, c) {
			addf("const violation: %v != %v", value, c)
		}
	}

	if enum, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if reflect.DeepEqual(value, e) {
				found = true
				break
			}
		}
		if !found {
			addf("value %v not in enum", value)
		}
	}

	switch v := value.(type) {
	case string:
		if min, ok := schema["minLength"].(float64); ok && float64(utf8.RuneCountInString(v)) < min {
			addf("string length %d < minLength %v", utf8.RuneCountInString(v), min)
		}
		if pat, ok := schema["pattern"].(string); ok {
			re, err := regexp.Compile(pat)
			if err != nil {
				addf("invalid pattern %q: %v", pat, err)
			} else if !re.MatchString(v) {
				addf("string %q does not match pattern %q", v, pat)
			}
		}
		if format, ok := schema["format"].(string); ok && format == "date-time" {
			if _, err := time.Parse(time.RFC3339, v); err != nil {
				addf("string %q is not RFC3339 date-time", v)
			}
		}
	case float64:
		if min, ok := schema["minimum"].(float64); ok && v < min {
			addf("number %v < minimum %v", v, min)
		}
	case map[string]any:
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				key, ok := r.(string)
				if !ok {
					continue
				}
				if _, present := v[key]; !present {
					addf("missing required property %q", key)
				}
			}
		}
		props, _ := schema["properties"].(map[string]any)
		additional, hasAdditional := schema["additionalProperties"]
		for k, sub := range v {
			propSchema, ok := props[k].(map[string]any)
			if !ok {
				if hasAdditional && additional == false {
					addf("additional property %q not allowed", k)
				}
				continue
			}
			errs = append(errs, validateSchemaValue(sub, propSchema, root, path+"/"+k)...)
		}
	case []any:
		if items, ok := schema["items"].(map[string]any); ok {
			for i, item := range v {
				errs = append(errs, validateSchemaValue(item, items, root, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
		if unique, ok := schema["uniqueItems"].(bool); ok && unique {
			for i := 1; i < len(v); i++ {
				for j := 0; j < i; j++ {
					if reflect.DeepEqual(v[i], v[j]) {
						addf("duplicate item at index %d", i)
						break
					}
				}
			}
		}
	}
	return errs
}

func matchesSchemaType(value any, typ string) bool {
	switch typ {
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "integer":
		f, ok := value.(float64)
		return ok && f == math.Trunc(f)
	case "number":
		_, ok := value.(float64)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "null":
		return value == nil
	}
	return false
}

func resolveSchemaRef(ref string, root map[string]any) (map[string]any, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	cur := root
	for _, seg := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		next, ok := cur[seg]
		if !ok {
			return nil, false
		}
		m, ok := next.(map[string]any)
		if !ok {
			return nil, false
		}
		cur = m
	}
	return cur, true
}

func stringSlice(t *testing.T, v any) []string {
	t.Helper()
	arr, ok := v.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T", v)
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("expected string item, got %T", item)
		}
		out = append(out, s)
	}
	return out
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
