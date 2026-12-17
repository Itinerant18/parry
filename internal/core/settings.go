package core

import (
	"errors"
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

	provider := first(f.Provider, getenv("PARRY_PROVIDER"), u.Provider)
	// An explicit switch to Ollama must never inherit a saved cloud URL.
	// Keep explicit model/base overrides, drop defaults for the old provider.
	if u.Provider != "" && !strings.EqualFold(provider, u.Provider) {
		u.Model, u.APIBase, u.APIKeyEnv = "", "", ""
	}
	r := llm.Config{
		LocalOnly: u.LocalOnly || f.LocalOnly,
		Provider:  provider,
		Model:     first(f.Model, getenv("PARRY_MODEL"), u.Model),
		BaseURL:   first(f.BaseURL, getenv("PARRY_API_BASE"), u.APIBase),
	}
	// The key named by api_key_env belongs to the provider and endpoint in the
	// same file: if a flag or the environment points elsewhere, it is not sent.
	if u.APIKeyEnv != "" && strings.EqualFold(r.Provider, u.Provider) && strings.TrimRight(r.BaseURL, "/") == strings.TrimRight(u.APIBase, "/") {
		r.APIKeyEnv = u.APIKeyEnv
		if r.CheckKeyEndpoint() == nil {
			r.APIKey = first(getenv("PARRY_API_KEY"), getenv(u.APIKeyEnv))
		}
	}
	return r
}

var ErrNoAI = errors.New("AI is off. Use :setup or parry init to connect, ! for shell commands, or ?? to explain a command")

// Connect is shared by the CLI, setup and daemon. A nil client means the
// user explicitly disabled AI. Policy reloads and previews need no key file.
func Connect(cfg llm.Config) (llm.Connector, error) {
	cfg = cfg.WithDefaults()
	if cfg.Provider == "none" {
		return nil, nil
	}
	if err := cfg.CheckKeyEndpoint(); err != nil {
		return nil, err
	}
	if cfg.APIKey == "" && cfg.APIKeyEnv != "" {
		key, err := config.Credential(cfg.APIKeyEnv)
		if err != nil {
			return nil, err
		}
		cfg.APIKey = key
	}
	return llm.NewConnector(cfg)
}
