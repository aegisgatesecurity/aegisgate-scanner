// Package scanpaths enumerates well-known scan-target locations outside the
// walked root — starting with AI-agent configuration files.
//
// Design rule (founder-approved 2026-12-20): enumeration is strictly OPT-IN
// (--include-agent-configs). Default scans are unchanged so every downstream
// consumer — the five org CI gates, the pinned census, the fresh-clone passes,
// all baselines — stays byte-identical and machine-independent.
package scanpaths

import (
	"os"
	"path/filepath"
)

// Candidate is a well-known scan target: a display label (stable, base-name
// preserving — the detectors' instruction-file grammar classifies on the last
// path segment) and the absolute path on this machine.
type Candidate struct {
	Label string
	Abs   string
}

// agentConfigRelHome are user-global agent config locations, $HOME-relative.
// Conservative set: every entry is named by our own detector grammar
// (skill_rot / agent_poisoning / skill_rot_mcp).
var agentConfigRelHome = []string{
	".claude/CLAUDE.md",
	".codex/config.toml",
}

// agentConfigRelRoot are project-level agent config locations, relative to
// the scan root.
var agentConfigRelRoot = []string{
	"AGENTS.md",
	"CLAUDE.md",
	".cursorrules",
	".codex/config.toml",
	".mcp.json",
}

// AgentConfigCandidates returns the standard agent-config scan targets for
// this machine: $HOME-relative and root-relative locations, labeled with
// base-name-preserving display paths.
func AgentConfigCandidates(home, root string) []Candidate {
	var out []Candidate
	for _, rel := range agentConfigRelHome {
		out = append(out, Candidate{
			Label: "~/" + rel,
			Abs:   filepath.Join(home, filepath.FromSlash(rel)),
		})
	}
	for _, rel := range agentConfigRelRoot {
		out = append(out, Candidate{
			Label: rel,
			Abs:   filepath.Join(root, filepath.FromSlash(rel)),
		})
	}
	return out
}

// AgentConfigFiles filters the candidates down to files that exist on this
// machine. Absent paths are silently omitted — a machine without ~/.claude
// is normal, not an error. Duplicates (home == root edge case) collapse.
func AgentConfigFiles(home, root string) []Candidate {
	seen := map[string]bool{}
	var out []Candidate
	for _, c := range AgentConfigCandidates(home, root) {
		if seen[c.Abs] {
			continue
		}
		seen[c.Abs] = true
		if st, err := os.Stat(c.Abs); err == nil && !st.IsDir() {
			out = append(out, c)
		}
	}
	return out
}
