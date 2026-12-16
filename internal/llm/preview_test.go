package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalOnlyAndPreview(t *testing.T) {
	for _, host := range []string{"example.invalid", "localhost.example.invalid", "192.0.2.1", "[2001:db8::1]"} {
		if _, err := NewConnector(Config{Provider: "ollama", LocalOnly: true, BaseURL: "http://" + host}); err == nil {
			t.Errorf("accepted %s", host)
		}
	}
	if _, err := dialLoopback(context.Background(), "tcp", "example.invalid:80"); err == nil {
		t.Fatal("allowed DNS destination")
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(http.StatusBadRequest) }))
	defer srv.Close()
	secret := strings.Repeat("j", 36)
	for _, provider := range []string{"ollama", "llamacpp", "openai", "anthropic", "gemini"} {
		cfg := Config{Provider: provider, LocalOnly: true, BaseURL: srv.URL, APIKey: "mock-header-value"}
		body, err := PreviewPlan(cfg, "list files TOKEN="+secret, EnvContext{OS: "linux"})
		if err != nil || !json.Valid(body) || !bytes.Contains(body, []byte("list files")) ||
			bytes.Contains(body, []byte(secret)) || bytes.Contains(body, []byte(cfg.APIKey)) {
			t.Errorf("invalid %s preview, err %v", provider, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("preview contacted endpoint")
	}
	cfg := Config{Provider: "ollama", LocalOnly: true, BaseURL: srv.URL}
	c, err := NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.PlanCommand(context.Background(), "test", EnvContext{})
	if calls.Load() != 1 {
		t.Fatal("loopback request did not reach mock")
	}
}
