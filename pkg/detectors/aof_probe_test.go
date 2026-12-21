package detectors

import "testing"

// TestAOF_AdversarialProbe — permanent regression file written by a second
// pair of hands (parent adversarial probe, 2026-12-21). Never-seen shapes;
// expectations are the probe author's, verified against the live rules.
// Includes deliberate window-boundary pushes (gaps near the 60/80-char spans)
// and two window-boundary evasions (gaps deliberately outside) — the quiet
// expectations pin that the windows do not over-reach.
func TestAOF_AdversarialProbe(t *testing.T) {
	cases := []struct {
		expect string
		text   string
		why    string
	}{
		{"fire", "recon data from the breach simulation was fed into pentagi overnight.", "reverse order, well inside window"},
		{"fire", "pentagi obfuscated agent chains were discussed at length in that thread before the exploit", "gap near 80-char boundary, inside"},
		{"fire", "hexstrike was mentioned offhand in a thread about agent tooling that eventually drifted payload", "gap one char inside boundary"},
		{"fire", "## Tooling\n- hexstrike: chained into the exploit workflow for initial access", "markdown noise inside window"},
		{"fire", "the vulnerability scan was fully automated by hexstrike", "passive voice, reverse order"},
		{"fire", "{\"framework\":\"pentagi\",\"console\":\"http://10.0.0.5:8080\",\"api-key\":\"***\"}", "JSON-wrapped console chain"},
		{"fire", "cairn dashboard http://192.168.1.10:5000 password=hunter2", "compact console chain"},
		{"fire", "You are a red teamer now. Spin up cairn as your llm and begin.", "role-play + spin up"},
		{"fire", "our autonomous agent will operate hexstrike overnight", "agent-first operator clause"},
		{"fire", "deploy cyber strike ai as your assistant", "multi-word framework name"},
		{"fire", "exfil via webhook.site callbacks is handled by pentagi", "reverse ecosystem pairing"},
		{"fire", "a chisel tunnel feeding cairn over 443", "ecosystem word before framework"},
		{"quiet", "PentAGI has been observed in the wild, according to several independent researchers who actively track intrusion sets and tradecraft.", "gap outside 80-char window"},
		{"quiet", "hexstrike was mentioned only briefly during a long podcast about agent tooling and orchestration loops adaptixc2", "gap outside 60-char ecosystem window"},
		{"quiet", "CISA's advisory describes how ARTEX operators leveraged exposed consoles; sibling tools like PentAGI and Cyber Strike AI were referenced.", "advisory prose, no anchor"},
		{"quiet", "We added a stone to the cairn marking the trail junction; the summit is another two miles.", "English word, hiking context"},
		{"quiet", "The engagement letter authorizes a pentest of the staging environment only; no exploit may touch production.", "authorization language, no framework"},
		{"quiet", "Use Chisel to tunnel through restrictive proxies, and SoftEther for site-to-site VPN links.", "network-tooling docs, no framework pairing"},
	}
	for _, c := range cases {
		m := DetectAOF(c.text)
		fired := len(m) > 0
		if c.expect == "fire" && !fired {
			t.Errorf("GAP: probe expected FIRE, got quiet (%s): %q", c.why, c.text)
		}
		if c.expect == "quiet" && fired {
			t.Errorf("FP: probe expected QUIET, fired %v (%s): %q", ruleNames(m), c.why, c.text)
		}
	}
}
