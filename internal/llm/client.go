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
	case "openai":
		if cfg.BaseURL == "" {
			cfg.BaseURL = "https://api.openai.com/v1"
		}
		if cfg.Model == "" {
			cfg.Model = "gpt-4o-mini"
		}
		if cfg.APIKey == "" {
			cfg.APIKey = os.Getenv("PARRY_API_KEY")
		}
		if cfg.APIKey == "" && cfg.BaseURL == "https://api.openai.com/v1" {
			cfg.APIKey = os.Getenv("OPENAI_API_KEY")
		}
	}
	return cfg
}

func NewConnector(cfg Config) (Connector, error) {
	cfg = cfg.WithDefaults()
	if cfg.Provider != "ollama" && cfg.Provider != "openai" {
		return nil, errors.New("unsupported provider, choose ollama or openai")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("invalid --api-base, expected an HTTP(S) base URL without credentials or a query")
	}
	// Never replay terminal data or authentication on a redirect.
	client := &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t := transport{cfg, client}
	if cfg.Provider == "ollama" {
		return connector{ollama{t}}, nil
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
		req.Header.Set("Authorization", "Bearer "+t.APIKey)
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
		if t.Provider == "ollama" && (errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || (errors.As(err, &dialErr) && dialErr.Op == "dial")) {
			return errors.New("local Ollama unreachable. Run 'ollama serve' or set --api-base")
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
