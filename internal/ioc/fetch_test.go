// SPDX-License-Identifier: Apache-2.0

package ioc

// Tests for the community-feed fetch step (queue task #3). All tests run
// fully offline against an httptest server and the committed fixture; the
// live-feed path is verified separately (see forge2-results.md).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fetchFixtureServer serves the committed indicators fixture for the whole
// test binary's lifetime (closed via t.Cleanup).
func fetchFixtureServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fetchFixtureBody loads the committed indicators fixture.
func fetchFixtureBody(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "indicators-artex.csv"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return string(data)
}

// expectedFingerprint independently reimplements the platform fingerprint
// scheme hex(sha256(type + "\x00" + value)) so tests do not merely re-run
// the production function.
func expectedFingerprint(t *testing.T, iocType, value string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(iocType + "\x00" + value))
	return hex.EncodeToString(sum[:])
}

func TestFetchIndicatorsCSV_FixtureFeed(t *testing.T) {
	srv := fetchFixtureServer(t, fetchFixtureBody(t))

	// nil client exercises the default-timeout client path.
	got, err := FetchIndicatorsCSV(context.Background(), nil, srv.URL, "artex")
	if err != nil {
		t.Fatalf("FetchIndicatorsCSV: %v", err)
	}

	// The fetch step adds transport, not transformation: its output must be
	// deep-equal to parsing the same bytes from disk.
	f, err := os.Open(filepath.Join("testdata", "indicators-artex.csv"))
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer f.Close()
	want, err := ParseIndicatorsCSV(f, "artex")
	if err != nil {
		t.Fatalf("ParseIndicatorsCSV: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fetch path output != direct parse output (len got=%d want=%d)", len(got), len(want))
	}

	// The fixture is an artex-only snapshot: every row carries the artex
	// framework token, so the token filter keeps all 351 data rows.
	if len(got) != 351 {
		t.Fatalf("candidate count = %d, want 351", len(got))
	}
	for _, c := range got {
		if c.Status != StatusPendingAdjudication {
			t.Fatalf("candidate %q status = %q, want pending_adjudication", c.Value, c.Status)
		}
		if c.Fingerprint != expectedFingerprint(t, c.IOCType, c.Value) {
			t.Fatalf("candidate %q fingerprint = %q, want independent scheme match", c.Value, c.Fingerprint)
		}
	}

	// First fixture row, pinned concretely (type user_agent passes through
	// the label-driven vocabulary; value case preserved).
	first := got[0]
	if first.Value != "artex-readonly/1.0" || first.IOCType != "user_agent" ||
		first.Severity != SeverityHigh || first.Confidence != "high" ||
		first.Framework != "artex" || first.Reported != "2026-11-09" ||
		first.Actor != "ARTEX operators" {
		t.Fatalf("first candidate = %+v", first)
	}
	if len(first.Sources) != 1 || first.Sources[0] != "Datadog Security Labs" {
		t.Fatalf("first candidate sources = %v", first.Sources)
	}
	if want := expectedFingerprint(t, "user_agent", "artex-readonly/1.0"); first.Fingerprint != want {
		t.Fatalf("first candidate fingerprint = %q, want %q", first.Fingerprint, want)
	}

	// Label-driven mapping stays visible: the fixture's "ipv4"-labelled CIDR
	// 92.255.57.0/24 maps to infrastructure_ip (its label), NOT to a
	// shape-derived type, and the value is preserved verbatim.
	var mislabel *Candidate
	for i := range got {
		if got[i].Value == "92.255.57.0/24" {
			mislabel = &got[i]
			break
		}
	}
	if mislabel == nil {
		t.Fatalf("mislabelled CIDR row missing from fetched candidates")
	}
	if mislabel.IOCType != "infrastructure_ip" || mislabel.Severity != SeverityMedium {
		t.Fatalf("mislabel candidate = %+v, want type infrastructure_ip severity medium", *mislabel)
	}
}

func TestFetchIndicatorsCSV_FrameworkFilter(t *testing.T) {
	srv := fetchFixtureServer(t, fetchFixtureBody(t))
	ctx := context.Background()

	lower, err := FetchIndicatorsCSV(ctx, nil, srv.URL, "artex")
	if err != nil {
		t.Fatalf("token artex: %v", err)
	}
	upper, err := FetchIndicatorsCSV(ctx, nil, srv.URL, "ARTEX")
	if err != nil {
		t.Fatalf("token ARTEX: %v", err)
	}
	empty, err := FetchIndicatorsCSV(ctx, nil, srv.URL, "")
	if err != nil {
		t.Fatalf("empty token: %v", err)
	}
	none, err := FetchIndicatorsCSV(ctx, nil, srv.URL, "no-such-framework")
	if err != nil {
		t.Fatalf("unmatched token: %v", err)
	}

	if len(lower) != 351 || len(upper) != 351 || len(empty) != 351 {
		t.Fatalf("counts artex=%d ARTEX=%d empty=%d, want 351 each", len(lower), len(upper), len(empty))
	}
	if len(none) != 0 {
		t.Fatalf("unmatched token produced %d candidates, want 0", len(none))
	}
}

func TestFetchIndicatorsCSV_Non200Status(t *testing.T) {
	// Point the fetch at a server that always returns 503.
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream exploded", http.StatusServiceUnavailable)
	}))
	t.Cleanup(fail.Close)

	_, err := FetchIndicatorsCSV(context.Background(), nil, fail.URL, "artex")
	if err == nil {
		t.Fatalf("expected error for 503 response")
	}
	if !strings.Contains(err.Error(), "unexpected status 503") {
		t.Fatalf("error = %v, want it to mention the 503 status", err)
	}
}

func TestFetchIndicatorsCSV_SizeCap(t *testing.T) {
	srv := fetchFixtureServer(t, fetchFixtureBody(t))

	saved := DefaultMaxFeedBytes
	DefaultMaxFeedBytes = 64
	t.Cleanup(func() { DefaultMaxFeedBytes = saved })

	_, err := FetchIndicatorsCSV(context.Background(), nil, srv.URL, "artex")
	if err == nil {
		t.Fatalf("expected error when body exceeds cap")
	}
	if !strings.Contains(err.Error(), "cap") {
		t.Fatalf("error = %v, want it to mention the byte cap", err)
	}
}

func TestFetchIndicatorsCSV_ContextCancelled(t *testing.T) {
	srv := fetchFixtureServer(t, fetchFixtureBody(t))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := FetchIndicatorsCSV(ctx, nil, srv.URL, "artex")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want it to wrap context.Canceled", err)
	}
}

func TestFetchIndicatorsCSV_EmptyURL(t *testing.T) {
	_, err := FetchIndicatorsCSV(context.Background(), nil, "", "artex")
	if err == nil || !strings.Contains(err.Error(), "feed url is empty") {
		t.Fatalf("error = %v, want empty-url error", err)
	}
}

func TestFetchIndicatorsCSV_InvalidURL(t *testing.T) {
	// A control character makes url.Parse fail inside NewRequestWithContext.
	_, err := FetchIndicatorsCSV(context.Background(), nil, "http://exa\nmple.com", "artex")
	if err == nil || !strings.Contains(err.Error(), "build feed request") {
		t.Fatalf("error = %v, want request-build error", err)
	}
}

func TestFetchIndicatorsCSV_MalformedCSV(t *testing.T) {
	srv := fetchFixtureServer(t, "type,value\nfoo,bar\n")

	_, err := FetchIndicatorsCSV(context.Background(), nil, srv.URL, "artex")
	if err == nil || !strings.Contains(err.Error(), "missing required column") {
		t.Fatalf("error = %v, want missing-required-column error", err)
	}
}

func TestFetchIndicatorsCSV_EmptyBody(t *testing.T) {
	srv := fetchFixtureServer(t, "")

	_, err := FetchIndicatorsCSV(context.Background(), nil, srv.URL, "artex")
	if err == nil || !strings.Contains(err.Error(), "read indicators header") {
		t.Fatalf("error = %v, want header-read error", err)
	}
}

func TestFetchIndicatorsCSV_BodyReadError(t *testing.T) {
	// Advertise a Content-Length larger than the body actually written, so
	// the client sees a truncated response and the body read fails.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		_, _ = w.Write([]byte("type,value\n"))
	}))
	t.Cleanup(srv.Close)

	_, err := FetchIndicatorsCSV(context.Background(), nil, srv.URL, "artex")
	if err == nil || !strings.Contains(err.Error(), "read feed body") {
		t.Fatalf("error = %v, want body-read error", err)
	}
}

func TestFetchIndicatorsCSV_RequestHeaders(t *testing.T) {
	var gotUA, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.UserAgent()
		gotMethod = r.Method
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	if _, err := FetchIndicatorsCSV(context.Background(), nil, srv.URL, "artex"); err != nil {
		// Empty 200 body is a header-read error; headers were still sent.
		var _ = err
	}
	if gotMethod != http.MethodGet {
		t.Fatalf("method = %q, want GET", gotMethod)
	}
	if gotUA != DefaultFeedUserAgent {
		t.Fatalf("user-agent = %q, want %q", gotUA, DefaultFeedUserAgent)
	}
}

func TestDefaultFeedURLCanonical(t *testing.T) {
	want := "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv"
	if DefaultFeedURL != want {
		t.Fatalf("DefaultFeedURL = %q, want %q", DefaultFeedURL, want)
	}
}
