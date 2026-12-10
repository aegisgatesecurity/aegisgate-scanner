// SPDX-License-Identifier: Apache-2.0

package ioc

// fetch.go is the FETCH side of the community-feed ingest step (queue task
// #3): FetchIndicatorsCSV retrieves the ThreatDefence/agentic-attack-
// detections community indicators feed over HTTP(S) and parses it into
// pending-adjudication candidates via ParseIndicatorsCSV.
//
// Fence: candidates only. Nothing here signs, promotes, or writes the
// platform's active bundle; the founder owns adjudication.
//
// Fetch-mechanism note: the queue task names "git clone via terminal", but
// network git commands are hard-blocked for Forge-W2 (repo-fence hook;
// aegisgate-conventions: "NEVER run git push, git remote, git fetch, or any
// network git command"). An HTTPS GET of the public raw CSV is the compliant
// equivalent: identical bytes, no git protocol, no remote touched.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	// DefaultFeedURL is the canonical raw location of the community
	// indicators feed: iocs/indicators.csv on the default branch of
	// ThreatDefence/agentic-attack-detections.
	DefaultFeedURL = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv"

	// DefaultFeedTimeout bounds a single feed fetch when the caller
	// supplies a nil *http.Client.
	DefaultFeedTimeout = 60 * time.Second

	// DefaultFeedUserAgent identifies the fetch step to the feed host.
	DefaultFeedUserAgent = "aegisgate-scanner-ioc-fetch/1.0"
)

// DefaultMaxFeedBytes caps the feed download so a hostile or broken upstream
// cannot drive unbounded memory use. The live feed is ~1 MB; 32 MiB is a
// generous ceiling. It is a var (not a const) so tests can exercise the cap
// path; callers must not mutate it concurrently with a fetch.
var DefaultMaxFeedBytes int64 = 32 << 20

// FetchIndicatorsCSV fetches the community indicators feed from url over
// HTTP(S) and returns the pending-adjudication candidates for rows whose
// framework token list contains frameworkToken (see ParseIndicatorsCSV for
// the parse contract: label-driven type mapping, case-preserving values,
// unknown confidence labels retained raw).
//
// client may be nil, in which case a client with DefaultFeedTimeout is used.
// The request honors ctx cancellation. A non-200 response, or a body larger
// than DefaultMaxFeedBytes, is an error.
//
// Candidates only: every returned candidate carries status
// "pending_adjudication"; this function never writes or signs a bundle.
func FetchIndicatorsCSV(ctx context.Context, client *http.Client, url string, frameworkToken string) ([]Candidate, error) {
	if url == "" {
		return nil, fmt.Errorf("feed url is empty")
	}
	body, err := fetchFeedBody(ctx, client, url, DefaultMaxFeedBytes)
	if err != nil {
		return nil, err
	}
	candidates, err := ParseIndicatorsCSV(bytes.NewReader(body), frameworkToken)
	if err != nil {
		return nil, fmt.Errorf("parse indicators feed: %w", err)
	}
	return candidates, nil
}

// fetchFeedBody GETs url with client (nil -> default-timeout client),
// requiring HTTP 200 and a body of at most maxBytes bytes.
func fetchFeedBody(ctx context.Context, client *http.Client, url string, maxBytes int64) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: DefaultFeedTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build feed request: %w", err)
	}
	req.Header.Set("User-Agent", DefaultFeedUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: unexpected status %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read feed body: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("feed body exceeds %d-byte cap", maxBytes)
	}
	return data, nil
}
