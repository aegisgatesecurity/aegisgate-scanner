// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — cache floor tests (90% doctrine, real assertions)
// =========================================================================
// Covers the error paths and eviction branches of the content-hash cache:
// unreadable paths, corrupt JSON, header invalidation, nil entries, dirty
// vs clean saves, write failures, removal failures, and both eviction
// policies via EvictNow.
// =========================================================================

package cache

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func hdr() CacheHeader {
	return CacheHeader{Version: CacheVersion, ScannerVersion: "vTest", PatternSetHash: "abc", MLEnabled: false}
}

func finding(id string) CacheFinding {
	return CacheFinding{RuleID: id, Category: "cat", Severity: "high", Confidence: 0.9, Message: "m", Line: 1}
}

func TestLoadReadErrorNotNotExist(t *testing.T) {
	// A path that exists but cannot be read as a file (a directory)
	// exercises the non-IsNotExist read-error branch.
	dir := t.TempDir()
	c, err := Load(dir, hdr())
	if err == nil {
		t.Fatalf("expected read error for directory path, got cache=%v", c)
	}
	if c != nil {
		t.Fatalf("expected nil cache on read error")
	}
}

func TestLoadCorruptJSONStartsFresh(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cache.json")
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p, hdr())
	if err != nil {
		t.Fatalf("corrupt cache must not fail the scan: %v", err)
	}
	if c == nil || c.EntryCount() != 0 {
		t.Fatalf("expected fresh empty cache, got %+v", c)
	}
}

func TestLoadHeaderMismatchInvalidates(t *testing.T) {
	for _, mutate := range []func(h *CacheHeader){
		func(h *CacheHeader) { h.Version = CacheVersion + 1 },
		func(h *CacheHeader) { h.ScannerVersion = "other" },
		func(h *CacheHeader) { h.PatternSetHash = "other" },
		func(h *CacheHeader) { h.MLEnabled = true },
	} {
		func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "cache.json")
			// Write a valid cache with the *current* header, one entry.
			c, err := Load(p, hdr())
			if err != nil {
				t.Fatal(err)
			}
			c.Put("h", []CacheFinding{finding("r")}, 10)
			if err := c.Save(); err != nil {
				t.Fatal(err)
			}
			// Load it back with a mutated (mismatching) header.
			bad := hdr()
			mutate(&bad)
			c2, err := Load(p, bad)
			if err != nil {
				t.Fatal(err)
			}
			if c2.EntryCount() != 0 {
				t.Fatalf("stale cache must be invalidated, got %d entries", c2.EntryCount())
			}
		}(t)
	}
}

func TestLoadNilEntriesMap(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cache.json")
	// A JSON file with a matching header but no entries map at all.
	body := `{"header":{"version":` + itoa(CacheVersion) + `,"scanner_version":"vTest","pattern_set_hash":"abc","ml_enabled":false}}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p, hdr())
	if err != nil {
		t.Fatal(err)
	}
	if c.entries == nil {
		t.Fatalf("entries map must be initialized on load")
	}
	// The nil map would panic on Put; prove it works.
	c.Put("h", nil, 1)
	if c.Get("h") != nil {
		t.Fatalf("expected nil findings back")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}

func TestSaveCleanIsNoop(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cache.json")
	c, err := Load(p, hdr())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Save(); err != nil {
		t.Fatalf("clean save must be a no-op success: %v", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("clean cache must not write a file")
	}
}

func TestSaveWriteFailure(t *testing.T) {
	dir := t.TempDir()
	// Parent is readable+executable but not writable: Load sees ENOENT
	// (fresh cache) while Save's WriteFile fails with EACCES.
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	c, err := Load(filepath.Join(ro, "cache.json"), hdr())
	if err != nil {
		t.Fatal(err)
	}
	c.Put("h", []CacheFinding{finding("r")}, 10)
	if err := c.Save(); err == nil {
		t.Fatalf("expected write error, got nil")
	}
}

func TestClearErrorsAndNoop(t *testing.T) {
	dir := t.TempDir()
	// Nonexistent path: documented no-op.
	if err := Clear(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("clear of missing file must be nil, got %v", err)
	}
	// A non-empty directory cannot be removed by os.Remove → real error.
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Clear(dir); err == nil {
		t.Fatalf("expected error clearing a directory path")
	}
	// Existing file: removed cleanly.
	p := filepath.Join(dir, "cache.json")
	if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Clear(p); err != nil {
		t.Fatalf("clear of existing file: %v", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("file must be gone after Clear")
	}
}

func TestEvictNowPolicies(t *testing.T) {
	t.Run("no policies set", func(t *testing.T) {
		c, err := Load(filepath.Join(t.TempDir(), "c.json"), hdr())
		if err != nil {
			t.Fatal(err)
		}
		c.EvictNow() // must not panic on an empty, policy-free cache
		if c.EntryCount() != 0 {
			t.Fatalf("expected 0 entries")
		}
	})
	t.Run("age-based eviction", func(t *testing.T) {
		c, err := Load(filepath.Join(t.TempDir(), "c.json"), hdr())
		if err != nil {
			t.Fatal(err)
		}
		c.MaxAge = 50 * time.Millisecond
		c.Put("old", []CacheFinding{finding("r")}, 10)
		// Force the entry to look expired.
		c.mu.Lock()
		e := c.entries["old"]
		e.CachedAt = time.Now().UTC().Add(-time.Hour)
		c.entries["old"] = e
		c.mu.Unlock()
		c.EvictNow()
		if c.EntryCount() != 0 {
			t.Fatalf("expired entry must be evicted, have %d", c.EntryCount())
		}
	})
	t.Run("size-based eviction", func(t *testing.T) {
		c, err := Load(filepath.Join(t.TempDir(), "c.json"), hdr())
		if err != nil {
			t.Fatal(err)
		}
		c.MaxEntries = 2
		c.Put("a", []CacheFinding{finding("r")}, 10)
		time.Sleep(2 * time.Millisecond)
		c.Put("b", []CacheFinding{finding("r")}, 10)
		time.Sleep(2 * time.Millisecond)
		c.Put("c", []CacheFinding{finding("r")}, 10)
		c.EvictNow()
		if n := c.EntryCount(); n != 2 {
			t.Fatalf("expected 2 entries after size eviction, got %d", n)
		}
		if c.Get("a") != nil {
			t.Fatalf("oldest entry 'a' must have been evicted")
		}
	})
}

func TestPatternSetHashDeterminism(t *testing.T) {
	a := PatternSetHash([]string{"x|a", "y|b"})
	b := PatternSetHash([]string{"y|b", "x|a"})
	if a != b {
		t.Fatalf("hash must be order-independent: %s vs %s", a, b)
	}
	if a == PatternSetHash([]string{"x|a"}) {
		t.Fatalf("different pattern sets must hash differently")
	}
}

func TestStatsAndEntryCount(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "c.json"), hdr())
	if err != nil {
		t.Fatal(err)
	}
	if c.Get("nope") != nil {
		t.Fatalf("unknown key must miss")
	}
	c.Put("hit", []CacheFinding{finding("r")}, 10)
	if c.Get("hit") == nil {
		t.Fatalf("stored key must hit")
	}
	h, m := c.Stats()
	if h != 1 || m != 1 {
		t.Fatalf("expected hits=1 misses=1, got %d/%d", h, m)
	}
	if c.EntryCount() != 1 {
		t.Fatalf("expected 1 entry")
	}
}
