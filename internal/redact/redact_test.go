package redact

import (
	"strings"
	"testing"
)

func TestScrubSecrets(t *testing.T) {
	payload := strings.Repeat("xY3_", 10)
	samples := []struct {
		name   string
		input  string
		secret string
	}{
		{"aws key", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"github token", "token=ghp_1234567890abcdefghijklmnopqrstuvwxyz", "ghp_1234567890abcdefghijklmnopqrstuvwxyz"},
		{"openai key", "export OPENAI_API_KEY=sk-proj-abc1234567890XYZ987654321", "sk-proj-abc1234567890XYZ987654321"},
		{"bearer header", "Authorization: Bearer super_secret_token_999", "super_secret_token_999"},
		{"basic auth url", "curl https://admin:s3cr3tp4ss@internal.corp/api", "s3cr3tp4ss"},
		{"env password", "DB_PASSWORD=my_super_secret_db_pwd", "my_super_secret_db_pwd"},
		{"PEM", "-----BEGIN RSA PRIVATE KEY-----\n" + payload + "\n-----END RSA PRIVATE KEY-----", payload},
		{"anthropic", "sk-ant-" + payload + "-", payload},
		{"google key", "AIza" + payload[:34] + "-", payload[:34]},
		{"JWT", "eyJabc.e30." + payload, payload},
		{"mixed case bearer", "authorization: bearer " + payload, payload},
		{"mixed case URL", "HTTPS://user:" + payload + "@example.test", payload},
		{"short password", "DB_PASS=abc", "abc"},
		{"quoted value", "AUTH='one two three'", "two three"},
		{"JSON credential", `{"service_cred":"aB1-dE2_fG3+hI4="}`, "aB1-dE2_fG3+hI4="},
		{"escaped quote", `TOKEN="first\"second"`, "second"},
	}

	for _, prefix := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"} {
		t.Run(prefix, func(t *testing.T) {
			if Scrub(prefix+payload) != "[REDACTED]" {
				t.Fatal("token not fully redacted")
			}
		})
	}
	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			got := Scrub(tc.input)
			if strings.Contains(got, tc.secret) {
				t.Errorf("secret %q leaked in scrubbed output: %q", tc.secret, got)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Errorf("expected [REDACTED] marker in %q", got)
			}
		})
	}
}

func TestEntropyAndPlainText(t *testing.T) {
	if shannonEntropy("0123456789abcdef") != 4 || shannonEntropy("éééé") != 0 {
		t.Fatal("unexpected entropy")
	}
	const plain = "git status --short\nno changes"
	if Scrub(plain) != plain {
		t.Fatal("plain command changed")
	}
}
