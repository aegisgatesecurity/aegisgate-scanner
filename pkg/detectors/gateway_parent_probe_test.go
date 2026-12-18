package detectors

import "testing"

// TestGatewayParentProbe: adversarial cases from parent validation —
// version-reference shapes the fixtures did not cover.
func TestGatewayParentProbe(t *testing.T) {
	cases := []struct {
		name, path, content string
		wantFire            bool
	}{
		{"litellm-proxy PyPI name", "requirements.txt", "litellm-proxy==1.112.0\n", true},
		{"ghcr image tag", "Dockerfile", "FROM ghcr.io/berriai/litellm:main-v1.112.0-stable\n", true},
		{"compose image", "docker-compose.yml", "image: litellm/litellm:1.113.5\n", true},
		{"version with v prefix", "requirements.txt", "litellm==v1.108.32\n", true},
		{"prose year no dots", "notes.txt", "litellm from 2026\n", false},
		{"unrelated pkg", "requirements.txt", "litellm-unrelated-pkg==2.0.0\n", false},
		{"generic oauth non-litellm", "app.yaml", "auth:\n  scheme: oauth2\n", false},
		{"markdown with config snippet", "onboarding.md", "mcp_servers:\n  - name: tools\n    auth:\n      type: oauth\n", false},
	}
	for _, c := range cases {
		got := DetectGatewayConfig(c.path, c.content)
		fired := false
		for _, m := range got {
			if m.Category == GatewayVersionRule || m.Category == GatewayMCPDiscoveryRule {
				fired = true
			}
		}
		if fired != c.wantFire {
			t.Errorf("%s: fired=%v want %v (%+v)", c.name, fired, c.wantFire, got)
		}
	}
}
