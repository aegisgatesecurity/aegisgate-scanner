// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — patternpull floor tests (90% doctrine)
// =========================================================================
// Real assertions over the puller's failure and edge paths: disabled
// puller, HTTP error statuses (304/401/500/other), malformed JSON,
// transport failures, Last-Modified tracking, registration failures,
// and healthz semantics.
// =========================================================================

package patternpull

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func validSetJSON(patterns string) string {
	return fmt.Sprintf(`{
		"api_version": "v1",
		"updated_at": "2026-12-07T00:00:00Z",
		"pattern_set": {
			"version": "v3", "source": "platform", "generated_at": "g", "hash": "h123",
			"patterns": [%s]
		}
	}`, patterns)
}

func TestPullDisabled(t *testing.T) {
	p := New("")
	if p.IsEnabled() {
		t.Fatalf("empty URL must disable the puller")
	}
	if _, err := p.Pull(); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected disabled error, got %v", err)
	}
	if err := p.Healthz(); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected disabled error from Healthz, got %v", err)
	}
	if n, err := p.PullAndRegister(); n != 0 || err == nil {
		t.Fatalf("PullAndRegister on disabled puller must fail with 0, got %d/%v", n, err)
	}
}

func TestPullStatusAndBodyErrors(t *testing.T) {
	t.Run("304 Not Modified", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotModified)
		}))
		defer srv.Close()
		p := New(srv.URL)
		res, err := p.Pull()
		if err != nil {
			t.Fatal(err)
		}
		if !res.FromCache || len(res.Patterns) != 0 {
			t.Fatalf("expected FromCache result, got %+v", res)
		}
		if n, err := p.PullAndRegister(); n != 0 || err != nil {
			t.Fatalf("304 pull must register nothing, got %d/%v", n, err)
		}
	})
	t.Run("401 Unauthorized", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		p := New(srv.URL)
		if _, err := p.Pull(); err == nil || !strings.Contains(err.Error(), "401") {
			t.Fatalf("expected 401 error, got %v", err)
		}
	})
	t.Run("500 server error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		p := New(srv.URL)
		if _, err := p.Pull(); err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("expected server error, got %v", err)
		}
	})
	t.Run("other unexpected status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		}))
		defer srv.Close()
		p := New(srv.URL)
		if _, err := p.Pull(); err == nil || !strings.Contains(err.Error(), "418") {
			t.Fatalf("expected unexpected status error, got %v", err)
		}
	})
	t.Run("malformed JSON", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "this is not json")
		}))
		defer srv.Close()
		p := New(srv.URL)
		if _, err := p.Pull(); err == nil || !strings.Contains(err.Error(), "parse JSON") {
			t.Fatalf("expected parse error, got %v", err)
		}
	})
	t.Run("transport failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		url := srv.URL
		srv.Close() // port now closed → connection refused
		p := New(url)
		if _, err := p.Pull(); err == nil || !strings.Contains(err.Error(), "request failed") {
			t.Fatalf("expected transport error, got %v", err)
		}
		if err := p.Healthz(); err == nil || !strings.Contains(err.Error(), "request failed") {
			t.Fatalf("expected healthz transport error, got %v", err)
		}
	})
	t.Run("request creation failure", func(t *testing.T) {
		p := New("http://[::1]:namedport") // invalid URL → NewRequest fails
		if _, err := p.Pull(); err == nil {
			t.Fatalf("expected request creation error")
		}
		if err := p.Healthz(); err == nil {
			t.Fatalf("expected healthz request creation error")
		}
	})
}

func TestPullLastModifiedAndAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sekrit" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Last-Modified", "Mon, 06 Dec 2026 00:00:00 GMT")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, validSetJSON(``))
	}))
	defer srv.Close()

	p := NewWithAPIKey(srv.URL, "sekrit")
	res, err := p.Pull()
	if err != nil {
		t.Fatal(err)
	}
	if res.FromCache || res.RawCount != 0 || res.Hash != "h123" || res.UpdatedAt == "" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if p.lastUpdated != "Mon, 06 Dec 2026 00:00:00 GMT" {
		t.Fatalf("Last-Modified must be tracked, got %q", p.lastUpdated)
	}
	// Second pull must send If-Modified-Since and fall back to the body
	// updated_at when no Last-Modified header is present.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-Modified-Since") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, validSetJSON(``))
	}))
	defer srv2.Close()
	p.url = srv2.URL
	res2, err := p.Pull()
	if err != nil {
		t.Fatalf("second pull must succeed when If-Modified-Since is sent: %v", err)
	}
	if res2 == nil {
		t.Fatal("nil result")
	}
}

func TestPullAndRegisterErrorsAndEmpty(t *testing.T) {
	t.Run("register failure on invalid regex", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, validSetJSON(`{"id":"1","name":"bad","regex":"([unclosed","severity":"high","category":"injection"}`))
		}))
		defer srv.Close()
		p := New(srv.URL)
		n, err := p.PullAndRegister()
		if err == nil || !strings.Contains(err.Error(), "register") {
			t.Fatalf("expected registration error, got %d/%v", n, err)
		}
	})
	t.Run("zero patterns registers nothing", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, validSetJSON(``))
		}))
		defer srv.Close()
		p := New(srv.URL)
		n, err := p.PullAndRegister()
		if n != 0 || err != nil {
			t.Fatalf("expected 0/nil, got %d/%v", n, err)
		}
	})
}

func TestHealthzStatuses(t *testing.T) {
	t.Run("non-200 is unhealthy", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		p := New(srv.URL)
		if err := p.Healthz(); err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("expected 503 healthz error, got %v", err)
		}
	})
	t.Run("200 with auth is healthy", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		p := NewWithAPIKey(srv.URL, "tok")
		if err := p.Healthz(); err != nil {
			t.Fatalf("healthy platform must return nil, got %v", err)
		}
	})
}

func TestStartPullLoopRespectsContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, validSetJSON(``))
	}))
	defer srv.Close()
	p := New(srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.StartPullLoop(ctx, 10*time.Millisecond)
		close(done)
	}()
	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("StartPullLoop did not exit after context cancellation")
	}
}

func TestContractsToPatternDefsSkipsInvalid(t *testing.T) {
	defs := contractsToPatternDefs([]patternEntry{
		{ID: "1", Name: "a", Regex: "x+"},
		{ID: "2", Name: "", Regex: "y+"}, // skipped: no name
		{ID: "3", Name: "c", Regex: ""},  // skipped: no regex
		{ID: "4", Name: "d", Regex: "z+", Severity: "CRITICAL", Category: "cat", Languages: []string{"go"}},
		{ID: "5", Name: "e", Regex: "w+", Severity: "unknown-sev"},
	})
	if len(defs) != 3 {
		t.Fatalf("expected 3 defs, got %d", len(defs))
	}
	if defs[0].Name != "a" || defs[1].Name != "d" || defs[2].Name != "e" {
		t.Fatalf("expected a,d,e retained, got %+v", defs)
	}
	if mapSeverity("critical") != mapSeverity("CRITICAL") {
		t.Fatalf("severity mapping must be case-insensitive")
	}
	if got := mapLanguages([]string{"go", "py"}); len(got) != 2 {
		t.Fatalf("expected 2 languages, got %d", len(got))
	}
}
