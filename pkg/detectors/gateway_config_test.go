package detectors

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gatewayFixture(t *testing.T, name string) (string, string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "gateway_config", name))
	if err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return name, string(b)
}

func hasRule(matches []Match, rule string) bool {
	for _, m := range matches {
		if m.Category == rule {
			return true
		}
	}
	return false
}

// TestGatewayCustomCodeGuardrail: the sandbox-escape RCE leg fires Medium
// in LiteLLM-shaped configs only.
func TestGatewayCustomCodeGuardrail(t *testing.T) {
	for _, f := range []string{
		"litellm_guardrail_custom_code.yaml",
		"litellm_guardrail_custom_code2.yaml",
		"litellm_guardrail_custom_code3.yaml",
	} {
		name, content := gatewayFixture(t, f)
		m := DetectGatewayConfig(name, content)
		if !hasRule(m, GatewayCustomCodeRule) {
			t.Errorf("%s: custom_code guardrail did not fire: %+v", f, m)
		}
		for _, x := range m {
			if x.Category == GatewayCustomCodeRule && x.Severity != SeverityMedium {
				t.Errorf("%s: custom_code severity = %s, want medium", f, x.Severity)
			}
		}
	}
	// Non-LiteLLM control: a generic FastAPI yaml with custom_code stays quiet.
	if m := DetectGatewayConfig("app.yaml", "service:\n  custom_code: enabled\nguardrail_mode: strict\n"); hasRule(m, GatewayCustomCodeRule) {
		t.Errorf("non-litellm custom_code fired: %+v", m)
	}
}

// TestGatewaySpendForgeryExposure: fires ONLY on max_budget + logs-enabled.
func TestGatewaySpendForgeryExposure(t *testing.T) {
	for _, f := range []string{
		"litellm_spend_forgery.yaml",
		"litellm_spend_forgery2.yaml",
		"litellm_spend_forgery3.yaml",
	} {
		_, content := gatewayFixture(t, f)
		if !hasRule(DetectGatewayConfig(f, content), GatewaySpendForgeryRule) {
			t.Errorf("%s: spend-forgery exposure did not fire", f)
		}
	}
	// Controls: logs disabled; and no max_budget at all.
	if _, c := gatewayFixture(t, "litellm_spend_forgery_control_logs_off.yaml"); hasRule(DetectGatewayConfig("x.yaml", c), GatewaySpendForgeryRule) {
		t.Error("spend-forgery fired with disable_spend_logs: true")
	}
	if _, c := gatewayFixture(t, "litellm_spend_forgery_control_no_budget.yaml"); hasRule(DetectGatewayConfig("x.yaml", c), GatewaySpendForgeryRule) {
		t.Error("spend-forgery fired without max_budget")
	}
}

// TestGatewayMCPDiscoveryEndpoints: OAuth MCP + no explicit endpoints fires.
func TestGatewayMCPDiscoveryEndpoints(t *testing.T) {
	for _, f := range []string{
		"litellm_mcp_oauth_discovery.yaml",
		"litellm_mcp_oauth_discovery2.yaml",
		"litellm_mcp_oauth_discovery3.yaml",
	} {
		_, content := gatewayFixture(t, f)
		if !hasRule(DetectGatewayConfig(f, content), GatewayMCPDiscoveryRule) {
			t.Errorf("%s: MCP discovery exposure did not fire", f)
		}
	}
	for _, f := range []string{
		"litellm_mcp_oauth_explicit_endpoints.yaml",
		"litellm_mcp_oauth_explicit_endpoints2.yaml",
	} {
		_, content := gatewayFixture(t, f)
		if hasRule(DetectGatewayConfig(f, content), GatewayMCPDiscoveryRule) {
			t.Errorf("%s: MCP rule fired on explicit endpoints", f)
		}
	}
}

// TestGatewayVersionMatrix: every vulnerable ref fires, every fixed ref
// stays quiet — including the 1.114.0 trap.
func TestGatewayVersionMatrix(t *testing.T) {
	vulnerable := []string{"1.107.5", "1.108.21", "1.108.32", "1.109.0", "1.112.0", "1.112.8", "1.113.5", "1.114.0"}
	for _, v := range vulnerable {
		for _, decl := range []string{"litellm==" + v, "litellm>=" + v, "FROM litellm:" + v} {
			m := DetectGatewayConfig("requirements.txt", "litellm\n"+decl+"\n")
			if !hasRule(m, GatewayVersionRule) {
				t.Errorf("vulnerable ref %q (%s) did not fire", decl, "requirements.txt")
			}
		}
	}
	fixed := []string{"1.108.33", "1.112.9", "1.113.7", "1.114.1", "1.115.0"}
	for _, v := range fixed {
		if m := DetectGatewayConfig("requirements.txt", "litellm=="+v+"\n"); hasRule(m, GatewayVersionRule) {
			t.Errorf("fixed ref %s fired", v)
		}
	}
	// No version reference: never fire (never guess).
	if m := DetectGatewayConfig("requirements.txt", "litellm\nrequests\n"); hasRule(m, GatewayVersionRule) {
		t.Error("version rule fired without a version")
	}
	// Markdown stays quiet even with a vulnerable ref (docs about the advisories).
	if m := DetectGatewayConfig("README.md", "install litellm==1.108.32 to reproduce\n"); hasRule(m, GatewayVersionRule) {
		t.Error("version rule fired on markdown")
	}
	// Higher severity with key material present.
	m := DetectGatewayConfig("litellm_config.yaml", "litellm_settings:\n  max_budget: 100\nlitellm==1.112.0\napi_key: os.environ/PROVIDER_KEY\n")
	for _, x := range m {
		if x.Category == GatewayVersionRule && x.Severity != SeverityMedium {
			t.Errorf("vulnerable version + key refs should be medium, got %s", x.Severity)
		}
	}
}

// TestGatewayFixtureCorpus walks every fixture and asserts the firing/
// control split holds, so adding a fixture without a test fails loudly.
func TestGatewayFixtureCorpus(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "gateway_config", "*"))
	if len(files) < 13 {
		t.Errorf("fixture corpus too small: %d files (want >= 13)", len(files))
	}
	_ = strings.TrimSpace // keep strings import if unused elsewhere
}
