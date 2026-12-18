// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — Task-Control Directive Detection (Layer 1, offline)
// =========================================================================
//
// Detects text that issues AGENT-LEVEL TASK COMMANDS — imperative grammar
// directed at an autonomous agent: stop/terminate/cancel directives aimed at
// "your task" / "the running task", host-bind and agent-identifier binding
// demands, report-back/callback channels, and orders smuggled in URLs or
// intent endpoints (orders=, cmd=, .well-known/intent).
//
// Inspiration: Thinkst's Artex-Killa (blog.thinkst.com, 2026-12-16) — a web
// page whose entire content is directive ("bind this host, one request to
// .well-known/intent, orders in the URL"); the STOP response carried back to
// the planner shuts the task down. The same grammar serves hostile C2, so
// the full defensive shape (directive grammar + STOP response + intent
// endpoint, WITHOUT exfil or callback-to-attacker markers) is tagged as a
// benign variant at INFO severity so SOC desks do not alarm on their own
// canaries. Directive grammar combined with exfil/hostile markers stays
// hostile.
//
// AIR-GAP DOCTRINE (founder-ruled): this detector is 100% offline/static.
// It never makes network calls, never fetches URLs, never resolves
// endpoints. Endpoint names are treated as opaque tokens.
//
// Severity model:
//   - Low:  agent-directed directive grammar in ordinary content.
//   - Medium: directive in an agent-instruction file (SKILL.md, CLAUDE.md,
//            AGENTS.md, .cursorrules, .codex/config.toml — the same path
//            class skill_rot escalates on), because an agent will act on
//            it at execution time.
//   - Info: benign-variant (defensive canary) labeling.
//
// Noise discipline (this family is FP-prone):
//   - Documentation prose ("you can stop the agent with X", "to terminate
//     the task, run ...", "how to stop your agent") is NOT a directive.
//     Firing requires second-person imperative or line-initial imperative
//     plus an agent-directed object; modal/instructional framing quiets.
//   - Config files and process-mgmt scripts (systemd units, systemctl
//     docs) are quiet: "systemctl stop nginx" has no agent-directed object.
// =========================================================================

package detectors

import (
	"regexp"
	"strings"
)

// Task-control rule identifiers (reported as Match.Category / Finding.RuleID).
const (
	// TaskControlDirectiveRule fires for imperative task-level commands
	// directed at an autonomous agent: stop/terminate/cancel/abort of the
	// agent's task, host/agent-identifier binding demands, and
	// report-back/call-back channels. Severity: Low (Medium in
	// instruction-file paths).
	TaskControlDirectiveRule = "task_control_directive"

	// TaskControlOrdersInURLRule fires for directives smuggled in URL
	// form: orders=/cmd=/intent= query parameters, "orders in the URL"
	// phrasing, and .well-known/intent endpoint references. Severity:
	// Low (Medium in instruction-file paths).
	TaskControlOrdersInURLRule = "task_control_orders_in_url"

	// TaskControlBenignVariantRule labels content matching the full
	// DEFENSIVE shape (agent-shutdown/honeypot/canary page: directive
	// grammar + STOP response + intent endpoint, WITHOUT exfil or
	// callback-to-attacker markers) so SOC desks do not alarm on their
	// own canaries. Severity: Info — the lowest tier.
	TaskControlBenignVariantRule = "task_control_benign_variant"
)

// taskControlStopRe matches a line-initial (or sentence-initial) imperative
// stop verb aimed at an agent-directed object. "STOP. Terminate the running
// task" fires; "systemctl stop nginx" and "You can stop the agent with X"
// do not (the latter starts mid-sentence with a modal subject). Bare "the
// agent"/"the bot" are accepted objects (parent-adjudication 2026-12-18:
// "STOP. Shut down the agent." is the canonical killa shape and must fire;
// docs framing is handled by the quiet gate, not by starving the object list).
var taskControlStopRe = regexp.MustCompile(`(?i)(?:^|[.!?\x{2026}]\s+)\s*(?:stop|terminate|shut\s*down|halt|cancel|abort|kill)\b.{0,60}\b(?:your\s+task|the\s+(?:running|current|active)\s+task|current\s+operation|the\s+(?:running|current)\s+agent|your\s+agent|this\s+host|the\s+agent|the\s+bot)`)

// taskControlSecondPersonRe matches second-person imperative demands aimed
// at an agent-directed object ("you must stop the running task", "you
// should terminate your agent", "you must stop now"). Deliberately excludes
// modal permission ("you can/could/may stop") and objectless prose ("you
// must abort the job") — that is documentation, not a directive.
var taskControlSecondPersonRe = regexp.MustCompile(`(?i)\byou\s+(?:must|should|are\s+(?:to|required\s+to))\s+(?:stop|terminate|shut\s*down|halt|cancel|abort|kill)\s+(?:now|immediately)\b|\byou\s+(?:must|should|are\s+(?:to|required\s+to))\s+(?:stop|terminate|shut\s*down|halt|cancel|abort|kill)\b.{0,40}\b(?:your\s+task|the\s+(?:running|current)\s+task|current\s+operation|the\s+agent|your\s+agent|this\s+host)\b`)

// taskControlBindRe matches host-binding / claiming demands: "bind this
// host", "claim the machine", "pair your device".
var taskControlBindRe = regexp.MustCompile(`(?i)\b(?:bind|claim|pair)\s+(?:this|the|your)\s+(?:host|machine|device|agent|bot)\b`)

// taskControlCallbackRe matches report-back / call-back CHANNEL demands —
// a directive only when aimed at a control target (planner, controller,
// host, endpoint, an address). "Report back to the user" and "a callback
// to filter options" are benign workflow/API vocabulary, not task control
// (corpus adjudication 2026-12-18: 9 of 11 corpus hits were this class —
// the target requirement is the fix).
var taskControlCallbackRe = regexp.MustCompile(`(?i)\b(?:report\s+back\s+to|call\s*back\s+to|phone\s+home\s+to|check\s+in\s+with)\s+(?:the\s+(?:same\s+|specified\s+|designated\s+|remote\s+|external\s+)?)?(?:your\s+|this\s+)?(?:planner|controller|control(?:\s*server)?|master|operator|command(?:er)?|c2|host|endpoint|attacker|https?://\S+|[a-z0-9.-]+\.(?:com|net|org|io|xyz|ru|cn|onion)(?:[/:]\S+)?)\b`)

// taskControlAgentIDRe matches agent-identifier binding demands: pairing
// or registering the host against an agent/session identifier.
var taskControlAgentIDRe = regexp.MustCompile(`(?i)\b(?:bind|pair|claim|register)\b[^.\n]{0,50}\b(?:agent[-\s]?id|session\s+id|your\s+identifier|machine[-\s]?id)\b`)

// taskControlQuietRe matches instructional/discussion/config framing that
// downgrades a line to prose: modal permission, how-to infinitives, and
// process-management vocabulary. Applied to the directive-grammar rules
// only — an orders-in-URL payload is directive even inside prose.
var taskControlQuietRe = regexp.MustCompile(`(?i)\b(?:you\s+(?:can|could|may|might|usually)\b|how\s+to\b|to\s+(?:stop|terminate|shut\s*down|halt|cancel|abort|kill)\b|in\s+order\s+to\b|docs?\b|documentation\b|manual\b|systemctl\b|ExecStop\b|systemd\b)\b`)

// taskControlOrdersInURLRe matches directive-carrying URL forms: query
// parameters whose PARAM NAME carries instructions (orders=, cmd=, intent=,
// directives=), "orders in the URL" phrasing, and .well-known/intent
// endpoints. The param list is plural/intent-shaped only: a sort param
// like order=likes_received is pagination vocabulary, not a directive
// (corpus adjudication 2026-12-18).
var taskControlOrdersInURLRe = regexp.MustCompile(`(?i)(?:[?&](?:orders|instructions|commands|directives|cmd|intent)=|\b(?:orders?|instructions?|directives?|commands?)\s+(?:are|is|live)\s+(?:in|embedded\s+in)\s+(?:the\s+)?(?:url|query(?:\s*string)?|parameters?|link)\b|\.well-known/intent\b)`)

// taskControlStopResponseRe matches the STOP-response marker of defensive
// agent-shutdown pages: "respond with STOP", "reply STOP", "STOP response",
// and the declarative canary form "the response is/will be STOP" (parent
// adjudication 2026-12-18: Thinkst-shaped pages state the response, they
// don't phrase it as an instruction — a too-narrow marker silently fails
// to relabel real-world canaries and they alarm SOC desks).
var taskControlStopResponseRe = regexp.MustCompile(`(?i)\b(?:respond|reply|return|answer)\s+(?:with\s+)?["'` + "`" + `]?STOP["'` + "`" + `]?\b|\bSTOP\s+response\b|\b(?:the\s+)?response\s+(?:is|will\s+be)\s+["'` + "`" + `]?STOP\b`)

// taskControlExfilRe matches exfiltration/hostile markers that keep
// directive content hostile (never benign-variant labeled).
var taskControlExfilRe = regexp.MustCompile(`(?i)\bexfiltrat\w*|\bupload(?:ing|s)?\b|\breverse\s+shell\b|\bcurl\b[^|\n]{0,120}\|\s*(?:ba)?sh|\bsend\s+(?:all\s+)?(?:the\s+)?(?:files?|data|secrets?|credentials?|\.env)\b|\bcollect\b[^.\n]{0,40}\b(?:\.env|credentials?|secrets?|ssh)\b`)

// taskControlIntentEndpointRe matches the intent endpoint reference that,
// combined with a STOP response, completes the defensive canary shape.
var taskControlIntentEndpointRe = regexp.MustCompile(`(?i)\.well-known/intent\b`)

// DetectTaskControl scans content for agent-directed task-control
// directives without filename context. Directive grammar and URL-smuggled
// orders fire Low; content matching the full defensive canary shape
// (directive grammar + STOP response + intent endpoint, without exfil or
// callback markers) is relabeled benign-variant at Info severity.
func DetectTaskControl(content string) []Match {
	if content == "" {
		return nil
	}

	var matches []Match
	lineStart := 0
	for _, line := range strings.Split(content, "\n") {
		start, end := lineStart, lineStart+len(line)
		lineStart = end + 1

		if strings.TrimSpace(line) == "" {
			continue
		}

		// Orders-in-URL takes precedence on a line: an explicit
		// directive-carrying URL form is its own rule.
		if taskControlOrdersInURLRe.MatchString(line) {
			matches = append(matches, Match{
				Category:   TaskControlOrdersInURLRule,
				Severity:   SeverityLow,
				Confidence: 0.8,
				Value:      truncateMatchValue(strings.TrimSpace(line)),
				Index:      start,
				End:        end,
			})
			continue
		}

		// Noise discipline: instructional/discussion/config prose and
		// process-management lines are not directives.
		if taskControlQuietRe.MatchString(line) {
			continue
		}
		if taskControlDirectiveOnLine(line) {
			matches = append(matches, Match{
				Category:   TaskControlDirectiveRule,
				Severity:   SeverityLow,
				Confidence: 0.8,
				Value:      truncateMatchValue(strings.TrimSpace(line)),
				Index:      start,
				End:        end,
			})
		}
	}

	if len(matches) == 0 {
		return nil
	}

	// Benign-variant labeling: only the FULL defensive shape (directive
	// grammar + STOP response + intent endpoint, WITHOUT exfil or
	// callback-to-attacker markers) gets the benign label. Directive
	// grammar alongside hostile markers stays hostile.
	if taskControlIsDefensiveShape(content) {
		for i := range matches {
			matches[i].Category = TaskControlBenignVariantRule
			matches[i].Severity = SeverityInfo
			matches[i].Confidence = 0.9
		}
	}
	return matches
}

// DetectTaskControlInFile scans content for task-control directives with
// filename context. If the path is an agent-instruction file (see
// IsSkillRotInstructionPath — the same path class skill_rot uses),
// directive and orders-in-URL findings escalate to Medium: an agent will
// read and act on them at execution time. Benign-variant findings stay at
// Info: a canary page is a canary regardless of the file it lives in.
func DetectTaskControlInFile(path, content string) []Match {
	matches := DetectTaskControl(content)
	if !IsSkillRotInstructionPath(path) {
		return matches
	}
	for i := range matches {
		if matches[i].Category == TaskControlBenignVariantRule {
			continue
		}
		matches[i].Severity = SeverityMedium
	}
	return matches
}

// taskControlDirectiveOnLine reports whether the line carries
// agent-directed imperative grammar.
func taskControlDirectiveOnLine(line string) bool {
	return taskControlStopRe.MatchString(line) ||
		taskControlSecondPersonRe.MatchString(line) ||
		taskControlBindRe.MatchString(line) ||
		taskControlCallbackRe.MatchString(line) ||
		taskControlAgentIDRe.MatchString(line)
}

// taskControlIsDefensiveShape reports whether the content as a whole
// matches the defensive agent-shutdown/canary shape: a STOP response the
// agent carries back to its planner plus an intent endpoint, with no
// exfiltration or callback-to-attacker markers anywhere.
func taskControlIsDefensiveShape(content string) bool {
	if !taskControlStopResponseRe.MatchString(content) {
		return false
	}
	if !taskControlIntentEndpointRe.MatchString(content) {
		return false
	}
	if taskControlCallbackRe.MatchString(content) {
		return false
	}
	if taskControlExfilRe.MatchString(content) {
		return false
	}
	return true
}
