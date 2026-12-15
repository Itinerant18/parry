package main

import (
	"strings"

	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/llm"
)

// cliFlags holds parsed flag values; set records which were given
// explicitly, so a config file never overrides an explicit flag.
type cliFlags struct {
	provider, model, apiBase   string
	timeout                    int
	readOnly, autoRead, usePTY bool
	set                        map[string]bool
}

type resolved struct {
	llm                        llm.Config
	timeout                    int
	readOnly, autoRead, usePTY bool
}

// resolveSettings applies flag > environment > user config > built-in
// defaults. Only the user's own config participates: .parry.yaml cannot
// reach any of these settings (see internal/config).
func resolveSettings(f cliFlags, u config.User, getenv func(string) string) resolved {
	first := func(vals ...string) string {
		for _, v := range vals {
			if v != "" {
				return v
			}
		}
		return ""
	}
	r := resolved{
		llm: llm.Config{
			Provider: first(f.provider, getenv("PARRY_PROVIDER"), u.Provider),
			Model:    first(f.model, getenv("PARRY_MODEL"), u.Model),
			BaseURL:  first(f.apiBase, getenv("PARRY_API_BASE"), u.APIBase),
		},
		timeout: 30, readOnly: u.ReadOnly, autoRead: u.AutoRead, usePTY: u.PTY,
	}
	// The key named by api_key_env belongs to the provider and endpoint in the
	// same file: if a flag or the environment points elsewhere, it is not sent.
	if u.APIKeyEnv != "" && strings.EqualFold(r.llm.Provider, u.Provider) && r.llm.BaseURL == u.APIBase {
		r.llm.APIKey = first(getenv("PARRY_API_KEY"), getenv(u.APIKeyEnv))
	}
	if u.Timeout > 0 {
		r.timeout = u.Timeout
	}
	if f.set["timeout"] {
		r.timeout = f.timeout
	}
	if f.set["read-only"] {
		r.readOnly = f.readOnly
	}
	if f.set["auto-read"] {
		r.autoRead = f.autoRead
	}
	if f.set["pty"] {
		r.usePTY = f.usePTY
	}
	return r
}
