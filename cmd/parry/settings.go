package main

import (
	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/core"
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
	r := resolved{
		llm:     core.Provider(llm.Config{Provider: f.provider, Model: f.model, BaseURL: f.apiBase}, u, getenv),
		timeout: 30, readOnly: u.ReadOnly, autoRead: u.AutoRead, usePTY: u.PTY,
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
