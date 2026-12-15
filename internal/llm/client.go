package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

type Config struct {
	Provider, BaseURL, Model, APIKey string
}

// Defaults are resolved once at startup. Never use cloud credentials for
// Ollama or infer a switch to a cloud provider from a connection failure.
func (cfg Config) WithDefaults() Config {
	if cfg.Provider == "" {
		cfg.Provider = os.Getenv("PARRY_PROVIDER")
	}
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	if cfg.Provider == "" {
		cfg.Provider = "ollama"
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = os.Getenv("PARRY_API_BASE")
	}
	if cfg.Model == "" {
		cfg.Model = os.Getenv("PARRY_MODEL")
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	switch cfg.Provider {
	case "ollama":
		cfg.APIKey = ""
		if cfg.BaseURL == "" {
			cfg.BaseURL = "http://127.0.0.1:11434"
		}
		cfg.BaseURL = strings.TrimSuffix(strings.TrimSuffix(cfg.BaseURL, "/v1"), "/api")
		if cfg.Model == "" {
			cfg.Model = "qwen2.5-coder:7b"
		}
	case "llamacpp":
		if cfg.BaseURL == "" {
			cfg.BaseURL = "http://127.0.0.1:8080/v1"
		}
		if cfg.Model == "" {
			cfg.Model = "local" // llama-server serves the model it was started with
		}
		if cfg.APIKey == "" {
			cfg.APIKey = os.Getenv("PARRY_API_KEY") // optional llama-server --api-key
		}
	default:
		if d, ok := cloudDefaults[cfg.Provider]; ok {
			if cfg.BaseURL == "" {
				cfg.BaseURL = d.base
			}
			if cfg.Model == "" {
				cfg.Model = d.model
			}
			if cfg.APIKey == "" {
				cfg.APIKey = os.Getenv("PARRY_API_KEY")
			}
			// A vendor key is only ever sent to that vendor's own endpoint,
			// never to a custom --api-base.
			if cfg.APIKey == "" && cfg.BaseURL == d.base {
				cfg.APIKey = os.Getenv(d.keyEnv)
			}
		}
	}
	return cfg
}

// cloudDefaults holds the official endpoint, default model and vendor key
// variable for each cloud provider.
var cloudDefaults = map[string]struct{ base, model, keyEnv string }{
	"openai":    {"https://api.openai.com/v1", "gpt-4o-mini", "OPENAI_API_KEY"},
	"gemini":    {"https://generativelanguage.googleapis.com/v1beta", "gemini-3.8-flash", "GEMINI_API_KEY"},
	"anthropic": {"https://api.anthropic.com/v1", "claude-haiku-5-5", "ANTHROPIC_API_KEY"},
}

// Providers lists the supported connector names.
const Providers = "ollama, llamacpp, openai, gemini or anthropic"

// NewConnector builds exactly the configured provider. There is no fallback
// chain: a failing local endpoint never reroutes data to a cloud API.
func NewConnector(cfg Config) (Connector, error) {
	cfg = cfg.WithDefaults()
	d, cloud := cloudDefaults[cfg.Provider]
	if !cloud && cfg.Provider != "ollama" && cfg.Provider != "llamacpp" {
		return nil, errors.New("unsupported provider, choose " + Providers)
	}
	if cloud && cfg.Provider != "openai" && cfg.APIKey == "" && cfg.BaseURL == d.base {
		return nil, fmt.Errorf("%s needs an API key: set PARRY_API_KEY or %s", cfg.Provider, d.keyEnv)
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("invalid --api-base, expected an HTTP(S) base URL without credentials or a query")
	}
	// Never replay terminal data or authentication on a redirect.
	client := &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t := transport{cfg, client}
	switch cfg.Provider {
	case "ollama":
		return connector{ollama{t}}, nil
	case "llamacpp":
		return connector{llamaCPP{openAI{t}}}, nil
	case "gemini":
		return connector{gemini{t}}, nil
	case "anthropic":
		return connector{anthropic{t}}, nil
	}
	return connector{openAI{t}}, nil
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type transport struct {
	Config
	client *http.Client
}

func (t transport) Name() string { return t.Provider }

const maxResponseBytes = 1 << 20

func (t transport) send(ctx context.Context, path string, payload any, out any) error {
	method := http.MethodGet
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, t.BaseURL+path, body)
	if err != nil {
		return errors.New("invalid LLM request")
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if t.APIKey != "" {
		switch t.Provider {
		case "anthropic":
			req.Header.Set("x-api-key", t.APIKey)
		case "gemini":
			req.Header.Set("x-goog-api-key", t.APIKey) // header, never a ?key= query
		default:
			req.Header.Set("Authorization", "Bearer "+t.APIKey)
		}
	}
	if t.Provider == "anthropic" {
		req.Header.Set("anthropic-version", anthropicVersion)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Any failure to reach the local server gets the recovery hint:
		// refused, a dial error, or a reset before any response (WSL mirrored
		// networking accepts closed loopback ports on the Windows side, then
		// resets them instead of refusing).
		var dialErr *net.OpError
		localDown := errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || (errors.As(err, &dialErr) && dialErr.Op == "dial")
		switch {
		case localDown && t.Provider == "ollama":
			return errors.New("local Ollama unreachable. Run 'ollama serve' or set --api-base")
		case localDown && t.Provider == "llamacpp":
			return errors.New("local llama-server unreachable. Run 'llama-server -m <model.gguf>' or set --api-base")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("%s request timed out", t.Provider)
		}
		return fmt.Errorf("%s unreachable. Check --api-base", t.Provider)
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err := errors.Join(readErr, resp.Body.Close()); err != nil {
		return fmt.Errorf("failed to read %s response", t.Provider)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s HTTP %d", t.Provider, resp.StatusCode)
	}
	if len(data) > maxResponseBytes {
		return errors.New("LLM response too large")
	}
	if json.Unmarshal(data, out) != nil {
		return fmt.Errorf("invalid %s response", t.Provider)
	}
	return nil
}
