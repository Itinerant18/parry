package redact

import (
	"strings"
	"testing"
)

func TestScrubSecrets(t *testing.T) {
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
