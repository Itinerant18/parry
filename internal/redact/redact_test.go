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
		{"basic header", "Authorization: Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"},
		{"proxy basic header", "Proxy-Authorization: Basic cHJveHk6c2VjcmV0", "cHJveHk6c2VjcmV0"},
		{"postgres url", "postgres://app:pg_supersecret@db.internal:5432/prod", "pg_supersecret"},
		{"redis url", "redis://:redis_secret_pw@cache.internal:6379/0", "redis_secret_pw"},
		{"mysql url", "mysql://root:mysql_secret_pw@127.0.0.1/app", "mysql_secret_pw"},
		{"mongodb url", "mongodb+srv://user:mongodb_secret_pw@cluster.example/app", "mongodb_secret_pw"},
		{"lowercase pem", "-----begin rsa private key-----\n" + payload + "\n-----end rsa private key-----", payload},
		{"aws sts key", "ASIAIOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE"},
		// Fake fixtures, split so secret scanners do not flag the source.
		{"slack bot token", "xox" + "b-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx", "AbCdEfGhIjKlMnOpQrStUvWx"},
		{"stripe key", "sk_" + "live_1234567890abcdefghijklmnop", "sk_" + "live_1234567890abcdefghijklmnop"},
		{"stripe webhook", "whsec_1234567890abcdefghijklmnop", "whsec_1234567890abcdefghijklmnop"},
		{"gitlab token", "glpat-1234567890abcdefghij", "glpat-1234567890abcdefghij"},
		{"npm token", "npm_1234567890abcdefghijklmnopqrstuvwxyz", "npm_1234567890abcdefghijklmnopqrstuvwxyz"},
		{"huggingface token", "hf_1234567890abcdefghijklmnopqrstuv", "hf_1234567890abcdefghijklmnopqrstuv"},
		{"google oauth token", "ya29.a0AfH6SMC_example_token_value", "ya29.a0AfH6SMC_example_token_value"},
		{"x api key header", "X-API-Key: header_secret_value_123", "header_secret_value_123"},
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
