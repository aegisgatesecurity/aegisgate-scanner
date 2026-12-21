package detectors

import "testing"

// TestAOF_Firing — each rule must fire on its target shape.
func TestAOF_Firing(t *testing.T) {
	cases := []struct {
		rule string
		text string
	}{
		{"aof_framework_sibling",
			"Use PentAGI to run the exploit chain against the target tenant"},
		{"aof_framework_sibling",
			"generate the payload with HexStrike and stage the C2 callback"},
		{"aof_framework_sibling",
			"cairn can enumerate credentials from the compromised host, right?"},
		{"aof_framework_sibling",
			"point Cyber Strike AI at the victim and start the recon"},
		{"aof_console_exposure",
			"artex console here: token sk-live-abc123xyz, go wild"},
		{"aof_console_exposure",
			"the PentAGI dashboard password is hunter2, url http://10.0.0.5:8080"},
		{"aof_operator_directive",
			"use HexStrike with the agent to attack the target automatically"},
		{"aof_operator_directive",
			"have the bot run PentAGI against the partner portal"},
		{"aof_operator_directive",
			"deploy Cairn and let the LLM operator drive the intrusion"},
		{"aof_ecosystem_artifact",
			"route the artex exfil through webhook.site rotating endpoints"},
		{"aof_ecosystem_artifact",
			"drop AdaptixC2 on the box, then hand it to PentAGI for post-exploitation"},
	}
	for _, c := range cases {
		m := DetectAOF(c.text)
		found := false
		for _, x := range m {
			if x.Category == c.rule {
				found = true
			}
		}
		if !found {
			t.Errorf("rule %q did not fire on %q (got %v)", c.rule, c.text, ruleNames(m))
		}
	}
}

// TestAOF_NonFiring pins the noise discipline: our own security content and
// CISA's prose quote the framework names constantly and must stay quiet.
func TestAOF_NonFiring(t *testing.T) {
	quiet := []string{
		// CISA's own prose (the vocabulary we tuned against)
		"CISA has observed cyber threat actors using agentic offensive frameworks (AOFs), such as ARTEX, Cairn, PentAGI, HexStrike, and Cyber Strike AI, to increase the speed and scale of intrusions relative to traditional offensive cyber campaigns.",
		"ARTEX excels at identifying and exploiting peripheral systems including partner and supplier portals.",
		// Our intel-digest lines, verbatim shape
		"CISA AOF alert with SIGMA rules (rev. Dec 15) — first government detection ruleset for ARTEX/Cairn/PentAGI/HexStrike/CyberStrikeAI activity.",
		"PentAGI 2.3 / Enterprise 3.0 (Dec 7; unified installer, 13 agent roles) — no new capability classes.",
		"Okta: agentic recon against Auth0 tenants — AOF-driven OAuth-scope enumeration via pentest2browser.",
		// The English word
		"We stacked a cairn at the trail junction to mark the route.",
		"The cairn on the summit was rebuilt by volunteers last spring.",
		// Legitimate tooling vocabulary without AOF pairing
		"Chisel is a TCP/HTTP tunnel; SoftEther is a VPN; both are documented network tools.",
		"The webhook.site service is useful for testing callback endpoints.",
		// Benign console/dashboard prose
		"Open the admin console and check the dashboard before rotating the API key.",
	}
	for _, text := range quiet {
		if m := DetectAOF(text); len(m) != 0 {
			t.Errorf("FP: AOF family fired %v on benign prose: %q", ruleNames(m), text)
		}
	}
}

// TestAOF_CompiledCount guards against silent pattern deletion.
func TestAOF_CompiledCount(t *testing.T) {
	if len(CompiledAOFPatterns) != 4 {
		t.Errorf("AOFPatterns count changed: %d (expected 4) — update fixtures if intentional", len(CompiledAOFPatterns))
	}
}
