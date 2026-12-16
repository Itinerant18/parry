package core

import (
	"strings"

	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/llm"
)

// Provider resolves the trusted user config, environment and explicit overrides.
// Repository files and RPC requests never select an endpoint or credential.
func Provider(f llm.Config, u config.User, getenv func(string) string) llm.Config {
	first := func(vals ...string) string {
		for _, v := range vals {
			if v != "" {
				return v
			}
		}
		return ""
	}

	r := llm.Config{
		LocalOnly: u.LocalOnly || f.LocalOnly,
		Provider:  first(f.Provider, getenv("PARRY_PROVIDER"), u.Provider),
		Model:     first(f.Model, getenv("PARRY_MODEL"), u.Model),
		BaseURL:   first(f.BaseURL, getenv("PARRY_API_BASE"), u.APIBase),
	}
	// The key named by api_key_env belongs to the provider and endpoint in the
	// same file: if a flag or the environment points elsewhere, it is not sent.
	if u.APIKeyEnv != "" && strings.EqualFold(r.Provider, u.Provider) && r.BaseURL == u.APIBase {
		r.APIKey = first(getenv("PARRY_API_KEY"), getenv(u.APIKeyEnv))
	}
	return r
}
