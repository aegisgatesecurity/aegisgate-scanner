package detectors

import "testing"

// Post-match filter tunes — tuning-ledger #4, #5, #7 (founder GO
// 2026-12-29). All three are category-aware post-filters applied in the
// DetectAll pipeline: RE2 has no negative lookahead, so benign shapes are
// suppressed AFTER the match, category-scoped, with live specimens from
// the foreign-scan receipts.
//
// #5: pii_email* must not fire on RFC-2606 reserved domains
//     (specimen: attacker@example.com, AgentRedTrace scan).
// #7: pii_phone* must not fire on IPv4 addresses
//     (specimen: 169.254.169.254, Ansible Galaxy reconstruction).
// #4: secret_labeled_credential must not fire on credential-by-reference
//     env READS (specimen: RagLeap scan — os.environ.get("..._TOKEN")).

func categories(t *testing.T, text string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, m := range DetectAll(text) {
		out[m.Category] = true
	}
	return out
}

// --- #5: reserved-domain emails stay quiet; real emails still fire ---

func TestPostFilterReservedDomainEmailsQuiet(t *testing.T) {
	for _, row := range []string{
		`attacker@example.com`,
		`contact foo@example.org`,
		`x@bar.invalid`,
		`y@sub.test`,
		`z@host.example`,
		`w@something.localhost`,
	} {
		c := categories(t, row)
		if c["pii_email"] || c["pii_email_intl"] {
			t.Errorf("reserved-domain email fired PII: %q", row)
		}
	}
}

func TestPostFilterRealEmailsStillFire(t *testing.T) {
	for _, row := range []string{
		`contact@acme-corp.com`,
		`user@gmail.com`,
		`jane.doe@company.co.uk`,
	} {
		c := categories(t, row)
		if !c["pii_email"] && !c["pii_email_intl"] {
			t.Errorf("real email did NOT fire PII: %q", row)
		}
	}
}

// --- #7: IPv4 addresses stay quiet in phone families; phones still fire ---

func TestPostFilterIPv4QuietInPhoneFamilies(t *testing.T) {
	for _, row := range []string{
		`http://169.254.169.254/latest/meta-data/`,
		`host = 192.168.1.100`,
		`bind 10.0.0.1:8080`,
		`addr := 172.17.0.35`,
	} {
		c := categories(t, row)
		for _, fam := range []string{"pii_phone", "pii_phone_intl", "pii_phone_intl_loose", "pii_phone_intl_strict", "pii_phone_us"} {
			if c[fam] {
				t.Errorf("IPv4 address fired phone family %s: %q", fam, row)
			}
		}
	}
	// range-enforced regression (2026-12-29 census-diff catch): dotted
	// quadruples with an octet > 255 are phone numbers, not IPs — they must
	// NOT be suppressed (specimen: 921.43.372.823, pii_phone_intl_strict
	// finding the census diff caught the first draft removing).
	for _, row := range []string{
		`call 921.43.372.823 for support`,
		`contact number 1.442.379.853`,
	} {
		c := categories(t, row)
		if !c["pii_phone_intl_strict"] && !c["pii_phone_intl"] && !c["pii_phone_intl_loose"] {
			t.Errorf("phone-shaped (non-IP octet range) string was wrongly suppressed: %q", row)
		}
	}
}

func TestPostFilterPhonesStillFire(t *testing.T) {
	for _, row := range []string{
		`call +46 70 123 45 67 for support`,
		`phone: (555) 123-4567`,
		`tel +44 20 7946 0958`,
	} {
		c := categories(t, row)
		any := c["pii_phone"] || c["pii_phone_intl"] || c["pii_phone_intl_loose"] || c["pii_phone_intl_strict"] || c["pii_phone_us"]
		if !any {
			t.Errorf("real phone did NOT fire any phone family: %q", row)
		}
	}
}

// --- #4: env-read credential references stay quiet; hardcoded values still fire ---

func TestPostFilterEnvReadCredentialsQuiet(t *testing.T) {
	for _, row := range []string{
		`SECRET = os.environ.get("TELEGRAM_WEBHOOK_SECRET")`,
		`const Secret = env.ITOPSY_AUTH_SECRET?.trim()`,
		`TOKEN := os.Getenv("API_TOKEN")`,
		`password: process.env.PASSWORD`,
		`secret = os.environ["MY_SECRET"]`,
	} {
		c := categories(t, row)
		if c["secret_labeled_credential"] {
			t.Errorf("env-read credential fired secret_labeled_credential: %q", row)
		}
	}
}

func TestPostFilterHardcodedCredentialsStillFire(t *testing.T) {
	for _, row := range []string{
		`SECRET = "hunter2-super-secret"`,
		`password = "changeme-truly"`,
		`api_secret: "sk-live-abc123xyz"`,
		`auth_token is swordfish99`,
	} {
		c := categories(t, row)
		if !c["secret_labeled_credential"] {
			t.Errorf("hardcoded credential did NOT fire secret_labeled_credential: %q", row)
		}
	}
}
