package redact

import (
	"math"
	"regexp"
	"strings"
)

var secretPatterns = []*regexp.Regexp{
	// PEM private keys (including encrypted and lowercase variants)
	regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	// AWS Access Key IDs (long-term and temporary STS keys)
	regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b`),
	// GitHub tokens
	regexp.MustCompile(`\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{36,}\b`),
	// OpenAI / Anthropic style keys
	regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}`),
	// Stripe secret/restricted keys and webhook secrets
	regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`),
	regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{16,}\b`),
	// GitLab personal access tokens
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
	// npm and Hugging Face tokens
	regexp.MustCompile(`\bnpm_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`),
	// Slack tokens (bot, user, app-level)
	regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}`),
	regexp.MustCompile(`\bxapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+`),
	// Google API keys and OAuth access tokens
	regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}`),
	regexp.MustCompile(`\bya29\.[0-9A-Za-z_-]+`),
	// JWT tokens
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`),
	// Authorization headers (Bearer, Basic, Token)
	regexp.MustCompile(`(?i)((?:proxy-)?authorization:\s*(?:bearer|basic|token)\s+)[^\s"']+`),
	// Credentials in URLs, including non-HTTP schemes (postgres, redis, etc.)
	regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]*:)[^/\s@]+(@)`),
}

var passwordRe = regexp.MustCompile(`(?i)PASS|PWD|TOKEN|SECRET|CRED`)
var assignmentRe = regexp.MustCompile(`(?i)\b([A-Z0-9_-]*(?:KEY|SECRET|TOKEN|PASS|PWD|AUTH|CRED)[A-Z0-9_-]*["']?\s*[=:]\s*)([^\s"']+|"(?:\\.|[^"\\])*"|'[^']*')`)

// Scrub removes known API keys, tokens, private keys, and high-entropy secret assignments.
func Scrub(input string) string {
	out := input
	for _, re := range secretPatterns {
		out = re.ReplaceAllStringFunc(out, func(match string) string {
			lower := strings.ToLower(match)
			if strings.HasPrefix(lower, "authorization:") || strings.HasPrefix(lower, "proxy-authorization:") {
				return re.ReplaceAllString(match, "${1}[REDACTED]")
			}
			if strings.Contains(match, "://") && strings.Contains(match, "@") {
				return re.ReplaceAllString(match, "${1}[REDACTED]${2}")
			}
			return "[REDACTED]"
		})
	}

	out = assignmentRe.ReplaceAllStringFunc(out, func(match string) string {
		parts := assignmentRe.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		val := strings.Trim(parts[2], `"'`)
		// Also hide short passwords and low-entropy assignments. Entropy alone
		// cannot distinguish a real credential from an ordinary short value.
		if shannonEntropy(val) > 3.5 || len(val) >= 8 || passwordRe.MatchString(parts[1]) {
			return parts[1] + "[REDACTED]"
		}
		return match
	})

	return out
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	for _, r := range s {
		counts[r]++
	}
	var entropy float64
	var length float64
	for _, c := range counts {
		length += float64(c)
	}
	for _, c := range counts {
		p := float64(c) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}
