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

	"time"
)

type Config struct {
	Provider, BaseURL, Model, APIKey string
	APIKeyEnv                        string
	LocalOnly                        bool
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
				cfg.BaseURL = d.BaseURL
			}
			if cfg.Model == "" {
				cfg.Model = d.Model
			}
			if cfg.APIKey == "" {
				cfg.APIKey = os.Getenv("PARRY_API_KEY")
			}
			// A vendor key is only ever sent to that vendor's own endpoint,
			// never to a custom --api-base.
			if cfg.APIKey == "" && cfg.APIKeyEnv == "" && cfg.BaseURL == d.BaseURL {
				cfg.APIKey = os.Getenv(d.KeyEnv)
				if cfg.APIKey != "" {
					cfg.APIKeyEnv = d.KeyEnv
				}
			}
		}
	}
	return cfg
}

// Providers lists the supported connector names.
const Providers = "ollama, llamacpp, openai, gemini or anthropic"

// NewConnector builds exactly the configured provider. There is no fallback
// chain: a failing local endpoint never reroutes data to a cloud API.
func NewConnector(cfg Config) (Connector, error) {
	return newConnector(cfg, nil)
}

// PreviewPlan builds the provider's real request body. The preview transport
// stops before creating an HTTP request, including its credential headers.
func PreviewPlan(cfg Config, intent string, env EnvContext) (json.RawMessage, error) {
	var preview json.RawMessage
	c, err := newConnector(cfg, &preview)
	if err != nil {
		return nil, err
	}
	_, err = c.PlanCommand(context.Background(), intent, env)
	if !errors.Is(err, errPreview) {
		return nil, errors.New("could not construct planner preview")
	}
	return preview, nil
}

var errPreview = errors.New("planner request captured")

func newConnector(cfg Config, preview *json.RawMessage) (Connector, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.CheckKeyEndpoint(); err != nil {
		return nil, err
	}
	d, cloud := cloudDefaults[cfg.Provider]
	if !cloud && cfg.Provider != "ollama" && cfg.Provider != "llamacpp" {
		return nil, errors.New("unsupported provider, choose " + Providers)
	}
	if preview == nil && cloud && cfg.APIKey == "" {
		if cfg.APIKeyEnv != "" {
			return nil, fmt.Errorf("set %s or run parry init to save an API key", cfg.APIKeyEnv)
		}
		if cfg.Provider != "openai" && cfg.BaseURL == d.BaseURL {
			return nil, fmt.Errorf("%s needs an API key: set PARRY_API_KEY or %s", cfg.Provider, d.KeyEnv)
		}
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("invalid --api-base, expected an HTTP(S) base URL without credentials or a query")
	}
	// Never replay terminal data or authentication on a redirect.
	client := &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if cfg.LocalOnly {
		// Never resolve a caller-supplied hostname or use environment proxies.
		// Pin localhost to loopback, including for TLS, without changing Host.
		host := u.Hostname()
		if !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback() {
			return nil, errors.New("local-only model access requires a loopback IP or localhost in --api-base")
		}
		client.Transport = &http.Transport{DialContext: dialLoopback}
	}
	t := transport{Config: cfg, client: client, preview: preview}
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

func dialLoopback(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	if !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("non-loopback model connection refused")
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type transport struct {
	Config
	client  *http.Client
	preview *json.RawMessage
}

func (t transport) Name() string { return t.Provider }

const maxResponseBytes = 1 << 20

// httpStatus never includes the response body: it may echo the request.
type httpStatus struct {
	provider string
	code     int
}

func (e httpStatus) Error() string {
	msg := fmt.Sprintf("%s HTTP %d", e.provider, e.code)
	switch e.code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return msg + ": API key rejected. Check or replace it with :setup"
	case http.StatusTooManyRequests:
		return msg + ": rate limited. Wait a moment, or switch model or provider with :setup"
	}
	return msg
}

func (t transport) send(ctx context.Context, path string, payload any, out any) error {
	method := http.MethodGet
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if len(data) > 1<<20 {
			return errors.New("model request exceeds 1 MiB")
		}
		if t.preview != nil {
			*t.preview = data
			return errPreview
		}
		body = bytes.NewReader(data)
		method = http.MethodPost
	}
	if t.preview != nil {
		return errors.New("preview cannot send requests")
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
		// A loopback proxy can accept and immediately reset a closed port.
		// net/http may see EOF before the response headers, or a socket
		// error while writing the request. Both need the local startup hint.
		var dialErr *net.OpError
		localDown := errors.Is(err, io.EOF) || connectionLost(err) || (errors.As(err, &dialErr) && dialErr.Op == "dial")
		switch {
		case localDown && t.Provider == "ollama":
			if t.BaseURL == "http://127.0.0.1:11434" {
				return errors.New("local Ollama unreachable. Run :setup or parry init for a 0-GB cloud API, start 'ollama serve' for local AI, set --api-base, or use ! before a raw shell command")
			}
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
		return httpStatus{t.Provider, resp.StatusCode}
	}
	if len(data) > maxResponseBytes {
		return errors.New("LLM response too large")
	}
	if json.Unmarshal(data, out) != nil {
		return fmt.Errorf("invalid %s response", t.Provider)
	}
	return nil
}
