package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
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

func TestLocalOnlyRejectsBeforeDNS(t *testing.T) {
	// Sentinel resolver: even a lookup is a privacy violation. No external
	// DNS or network service is needed, including for public hostnames.
	old := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = old })
	var calls atomic.Int32
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, fmt.Errorf("unexpected lookup")
	}}
	for _, host := range []string{"example.com", "remote.example.invalid", "localhost.remote.invalid", "0.0.0.0", "10.0.0.1", "[::ffff:192.0.2.1]", "[::]", "[fe80::1]"} {
		if _, err := NewConnector(Config{Provider: "ollama", LocalOnly: true, BaseURL: "http://" + host}); err == nil {
			t.Errorf("URL allowed %s", host)
		}
		if conn, err := dialLoopback(context.Background(), "tcp", host+":80"); err == nil {
			_ = conn.Close()
			t.Errorf("dial allowed %s", host)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("DNS used for blocked address")
	}
}

func TestLocalOnlyRemoteRedirect(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		var count atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.Header().Set("Location", "https://remote.example.invalid/redirect")
			w.WriteHeader(status)
		}))
		c, err := NewConnector(Config{Provider: "ollama", BaseURL: srv.URL, LocalOnly: true})
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		_, err = c.PlanCommand(context.Background(), "fixture", EnvContext{})
		srv.Close()
		if count.Load() != 1 || err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", status)) {
			t.Fatalf("redirect %d was followed: %v", status, err)
		}
	}
}
