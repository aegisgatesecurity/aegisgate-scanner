package ioc

import (
	"testing"
)

// The embedded trust root decodes to valid key bytes of the right lengths
// (ed25519 public = 32 bytes; ML-DSA-65 public = 1952 bytes).
func TestEmbeddedTrustRootKeyShapes(t *testing.T) {
	ed, pq := EmbeddedTrustRoot()
	if ed == nil || pq == nil {
		t.Fatal("embedded trust root failed to decode")
	}
	if len(ed) != 32 {
		t.Fatalf("embedded ed25519 key = %d bytes, want 32", len(ed))
	}
	if len(pq) != 1952 {
		t.Fatalf("embedded ML-DSA-65 key = %d bytes, want 1952", len(pq))
	}
}

// trimKeyFile strips trailing newline/carriage-return/space runs.
func TestTrimKeyFile(t *testing.T) {
	cases := []struct{ in, want string }{
		{"abc\n", "abc"},
		{"abc\r\n", "abc"},
		{"abc ", "abc"},
		{"abc\n\n\r\n ", "abc"},
		{"abc", "abc"},
		{"", ""},
	}
	for _, c := range cases {
		if got := string(trimKeyFile([]byte(c.in))); got != c.want {
			t.Errorf("trimKeyFile(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
