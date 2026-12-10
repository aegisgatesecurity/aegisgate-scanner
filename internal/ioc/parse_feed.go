// SPDX-License-Identifier: Apache-2.0

package ioc

// Feed parsers for external ARTEX threat-intel CSVs. They produce Candidate
// values only — nothing here touches the platform's active bundle; the
// founder owns adjudication.
//
// Type mapping is label-driven ONLY via mapIOCType (vocabulary.go): a row's
// value is never re-typed from its shape, so upstream mislabels (e.g. the
// "ipv4"-labelled CIDR 92.255.57.0/24 in the 2026-12-08 ThreatDefence
// snapshot) stay visible for founder adjudication instead of being silently
// re-typed. Value case is preserved (normalizeValue trims only); defanged
// values pass through untouched.

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
)

// indicatorsRequiredColumns are the ThreatDefence/agentic-attack-detections
// community indicators.csv columns the parser requires:
//
//	type,value,confidence,context,actor,source,source_url,reported,review_by,framework
var indicatorsRequiredColumns = []string{"type", "value", "source", "framework"}

// ParseIndicatorsCSV parses the ThreatDefence/agentic-attack-detections
// community indicators.csv shape and returns one Candidate per row whose
// space-separated framework token list contains frameworkToken (case-
// insensitive token match; compound tags like "artex pentagi" match). An
// empty frameworkToken keeps every row. Rows missing required columns, or
// with empty value, are skipped. Type vocabulary is normalized via
// mapIOCType; confidence is mapped via normalizeSeverity (unknown labels
// yield "" rather than an invented rank) and the raw confidence string is
// retained on Candidate.Confidence.
func ParseIndicatorsCSV(r io.Reader, frameworkToken string) ([]Candidate, error) {
	csvr := csv.NewReader(r)
	csvr.FieldsPerRecord = -1 // allow variable column counts; we index by header name
	header, err := csvr.Read()
	if err != nil {
		return nil, fmt.Errorf("read indicators header: %w", err)
	}
	idx := map[string]int{}
	for i, name := range header {
		idx[strings.TrimSpace(strings.ToLower(name))] = i
	}
	for _, req := range indicatorsRequiredColumns {
		if _, ok := idx[req]; !ok {
			return nil, fmt.Errorf("missing required column %q in indicators CSV", req)
		}
	}

	var out []Candidate
	for {
		rec, err := csvr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read indicators row: %w", err)
		}
		if len(rec) < len(header) {
			continue // skip short rows defensively
		}
		get := func(col string) string {
			i, ok := idx[col]
			if !ok || i >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[i])
		}
		framework := get("framework")
		if frameworkToken != "" && !HasFrameworkToken(framework, frameworkToken) {
			continue
		}
		value := get("value")
		if value == "" {
			continue
		}
		iocType := mapIOCType(get("type"))
		conf := get("confidence")
		cand := Candidate{
			Fingerprint: Fingerprint(iocType, value),
			IOCType:     iocType,
			Severity:    Severity(normalizeSeverity(conf)),
			Value:       value,
			Sources:     []string{get("source")},
			Confidence:  conf,
			Context:     get("context"),
			Actor:       get("actor"),
			Framework:   framework,
			Reported:    get("reported"),
			Status:      StatusPendingAdjudication,
		}
		out = append(out, cand)
	}
	return out, nil
}

// ic3RequiredColumns are the IC3 flash advisory CSV columns the parser
// requires: IOC,Description.
var ic3RequiredColumns = []string{"ioc", "description"}

// ParseIC3CSV parses an IC3 flash advisory CSV (IOC,Description) and returns
// one Candidate per row. Rows whose IOC value is empty or contains whitespace
// are skipped: real IOC values (IPs, domains, URLs, hashes) are single tokens,
// so whitespace-bearing fields are annotation/prose rows, not indicators.
// Type is derived from Description via NormalizeIC3Description. Severity is
// left unspecified (empty) because IC3 advisories do not carry a confidence
// field. sourceLabel names the origin of the rows (e.g. "IC3 flash advisory
// 2026-11-13"); an empty label defaults to "IC3".
func ParseIC3CSV(r io.Reader, sourceLabel string) ([]Candidate, error) {
	if sourceLabel == "" {
		sourceLabel = "IC3"
	}
	csvr := csv.NewReader(r)
	csvr.FieldsPerRecord = -1
	header, err := csvr.Read()
	if err != nil {
		return nil, fmt.Errorf("read IC3 header: %w", err)
	}
	idx := map[string]int{}
	for i, name := range header {
		idx[strings.TrimSpace(strings.ToLower(name))] = i
	}
	for _, req := range ic3RequiredColumns {
		if _, ok := idx[req]; !ok {
			return nil, fmt.Errorf("missing required column %q in IC3 CSV", req)
		}
	}

	var out []Candidate
	for {
		rec, err := csvr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read IC3 row: %w", err)
		}
		if len(rec) < len(header) {
			continue
		}
		get := func(col string) string {
			i, ok := idx[col]
			if !ok || i >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[i])
		}
		value := get("ioc")
		if value == "" || strings.ContainsAny(value, " \t\r\n") {
			continue // empty or annotation/prose row, not an indicator
		}
		desc := get("description")
		iocType := NormalizeIC3Description(desc)
		cand := Candidate{
			Fingerprint: Fingerprint(iocType, value),
			IOCType:     iocType,
			Severity:    "", // IC3 advisories do not provide confidence
			Value:       value,
			Sources:     []string{sourceLabel},
			Confidence:  "",
			Context:     desc,
			Actor:       "",
			Framework:   "",
			Reported:    "",
			Status:      StatusPendingAdjudication,
		}
		out = append(out, cand)
	}
	return out, nil
}

// NormalizeIC3Description maps an IC3 Description label to the scanner
// candidate type vocabulary. Known labels map to the platform strings
// ("infrastructure_ip", "infrastructure_domain"); "outbound api call(s)"
// rows carry domain values, so they map to infrastructure_domain too —
// the raw label is preserved on Candidate.Context. Unknown labels pass
// through lowercased.
func NormalizeIC3Description(desc string) string {
	d := strings.ToLower(strings.TrimSpace(desc))
	switch d {
	case "ip address", "ip":
		return "infrastructure_ip"
	case "domain", "fqdn", "outbound api call", "outbound api calls":
		return "infrastructure_domain"
	default:
		return d
	}
}

// HasFrameworkToken reports whether the space-separated framework token list
// contains the given token (case-insensitive).
func HasFrameworkToken(framework, token string) bool {
	if framework == "" || token == "" {
		return false
	}
	tok := strings.ToLower(token)
	for _, t := range strings.Fields(framework) {
		if strings.ToLower(t) == tok {
			return true
		}
	}
	return false
}
