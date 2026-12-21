package detectors

import (
	"testing"

	"github.com/aegisgatesecurity/aegisgate-scanner/pkg/artifacts"
)

// TestArc4_TrajectoryClass — arc #4's reasoning-log artifact class: the
// durable behavioral residue agents leave behind (Hunt.io field guide
// 2026-12-16: run directories, session transcripts, reasoning logs, the
// exposed cmd-output log class).
func TestArc4_TrajectoryClass(t *testing.T) {
	cases := []struct {
		path string
		want artifacts.ArtifactClass
	}{
		{"agent-runs/cmd-output/transcript.log", artifacts.ClassAgentTrajectory},
		{"/opt/agent/sessions/trajectory.jsonl", artifacts.ClassAgentTrajectory},
		{".hermes/sessions/run-42.log", artifacts.ClassAgentTrajectory},
		{"logs/reasoning-notes.json", artifacts.ClassAgentTrajectory}, // reasoning keyword → trajectory class
		{"README.md", artifacts.ClassRAGDocument},
	}
	for _, c := range cases {
		if got := artifacts.ClassifyFile(c.path); got != c.want {
			t.Errorf("ClassifyFile(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}

// TestArc4_AOFNameExtension — the Hunt.io field-guide sibling names
// (BugTraceAI, Xalgorix, Strix, RedAmon) join the AOF sibling rule under
// the same offensive-context anchor discipline ("strix" and "cairn" are
// English words; the context anchor is the rule, the name is not).
func TestArc4_AOFNameExtension(t *testing.T) {
	firing := []string{
		"use BugTraceAI to run the exploit chain against the target",
		"point Xalgorix at the victim and start the recon",
		"the Strix agent confirmed the breach with a working exploit",
		"RedAmon builds the attack-surface graph and runs the payload staging",
	}
	for _, c := range firing {
		m := DetectAOF(c)
		found := false
		for _, x := range m {
			if x.Category == "aof_framework_sibling" {
				found = true
			}
		}
		if !found {
			t.Errorf("extended sibling name did not fire: %q", c)
		}
	}
	// English-word quiet controls: "strix" is an owl genus and an AMD
	// laptop APU family; without offensive context, no fire.
	quiet := []string{
		"AMD Strix Point reviews highlight the new architecture",
		"The strix owl hunts at dusk in the northern forest",
		"We hiked past a cairn and an old mining town on the trail",
	}
	for _, c := range quiet {
		if m := DetectAOF(c); len(m) != 0 {
			t.Errorf("AOF FP on benign prose: %q fired %v", c, ruleNames(m))
		}
	}
}
