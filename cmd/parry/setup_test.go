package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/llm"
)

type setupTransport func(*http.Request) (*http.Response, error)

func (f setupTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Keep the real preset URLs and headers all the way to RoundTrip. Only
// this test transport can substitute a loopback HTTP server for the vendor.
func setupServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, k := range []string{"PARRY_PROVIDER", "PARRY_API_BASE", "PARRY_MODEL", "PARRY_API_KEY", "OPENROUTER_API_KEY"} {
		t.Setenv(k, "")
	}
	server := httptest.NewServer(handler)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	old := http.DefaultTransport
	local := &http.Transport{}
	http.DefaultTransport = setupTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://openrouter.ai/api/v1/chat/completions" || r.Method != "POST" {
			t.Error("unexpected provider request")
			return nil, errors.New("unexpected request")
		}
		if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > 10*time.Second {
			t.Error("setup has no ten-second deadline")
		}
		copy := r.Clone(r.Context())
		copy.URL.Scheme, copy.URL.Host = target.Scheme, target.Host
		return local.RoundTrip(copy)
	})
	t.Cleanup(func() {
		http.DefaultTransport = old
		local.CloseIdleConnections()
		server.Close()
	})
}

func setupReply(w http.ResponseWriter) {
	const plan = `{"needs_clarification":false,"clarification_question":null,"target_os":"linux","summary":"Show directory","is_two_phase":false,"discovery_command":null,"command":"pwd","dry_run_command":null,"rollback_hint":null,"tokens":[],"model_risk_hint":"read_only"}`
	_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]any{"content": plan}}}})
}

func initInput(t *testing.T, input string) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, input); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	orig := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = orig; _ = r.Close() }()
	var code int
	out := stdout(t, func() { code = initCommand(false) })
	return code, out
}

func TestInitAndSessionKeyRetry(t *testing.T) {
	rejected, accepted := rand.Text(), rand.Text()
	var calls atomic.Int32
	setupServer(t, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil || !strings.Contains(string(body), "show current directory") || strings.Contains(string(body), "old-session-command") || strings.Contains(string(body), accepted) {
			t.Error("sample request leaked context or key")
		}
		if n == 2 {
			if r.Header.Get("Authorization") != "Bearer "+rejected {
				t.Error("retry test did not use entered key")
			}
			http.Error(w, rejected, http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+accepted {
			t.Error("missing key")
		}
		setupReply(w)
	})
	t.Setenv("OPENROUTER_API_KEY", accepted)
	code, out := initInput(t, "2\n\n")
	if code != 0 || calls.Load() != 1 || strings.Contains(out, accepted) || !strings.Contains(out, "✓ Connected to OpenRouter") || !strings.Contains(out, "https://openrouter.ai/keys") || strings.Contains(out, "\x1b]8") {
		t.Fatal("init with environment key failed")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(config.UserPath()), "credentials")); !os.IsNotExist(err) {
		t.Fatal("exported key persisted")
	}
	t.Setenv("OPENROUTER_API_KEY", "")
	f := setup(t, ":setup\n2\n"+rejected+"\nk\n"+accepted+"\n! pwd\n:quit\n")
	f.history = []llm.HistorySnapshot{{Command: "old-session-command"}}
	out = stdout(t, f.loop)
	if !strings.Contains(out, "HTTP 401") || !strings.Contains(out, "Connected to OpenRouter") || strings.Count(out, "Choose a provider") != 1 || calls.Load() != 3 {
		t.Fatal("failed to retry the same preset")
	}
	if f.client == nil || f.client == f.ai || f.client.Name() != "openai" || f.model != "openai/gpt-oss-20b" || len(f.launches) != 1 || f.launches[0].cmd != "pwd" {
		t.Fatal("session was not reloaded or connection test executed its proposal")
	}
	log, err := os.ReadFile(f.auditLogger.Path)
	if err != nil || len(log) == 0 {
		t.Fatal("missing shell audit")
	}
	yaml, err := os.ReadFile(config.UserPath())
	if err != nil {
		t.Fatal(err)
	}
	history, _ := json.Marshal(f.history)
	for _, value := range []string{accepted, rejected} {
		for _, surface := range []string{out, string(history), strings.Join(f.recallHistory(), " "), string(log), string(yaml)} {
			if strings.Contains(surface, value) {
				t.Fatal("key leaked outside the private credential file")
			}
		}
	}
	if key, err := config.Credential("OPENROUTER_API_KEY"); err != nil || key != accepted {
		t.Fatal("good key was not saved")
	}
	cfg, err := config.LoadUser()
	if err != nil {
		t.Fatal(err)
	}
	client, err := core.Connect(core.Provider(llm.Config{}, cfg.User, os.Getenv))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := client.PlanCommand(ctx, "show current directory", llm.EnvContext{}); err != nil || calls.Load() != 4 {
		t.Fatal("restart with saved credential failed")
	}
}

func TestSetupOfflineAndLocalOnly(t *testing.T) {
	setupServer(t, func(_ http.ResponseWriter, _ *http.Request) { t.Error("unexpected network request") })
	code, out := initInput(t, "0\n")
	if code != 0 || !strings.Contains(out, "AI is off") {
		t.Fatal("offline init failed")
	}
	got, err := config.LoadUser()
	if err != nil || got.User.Provider != "none" || firstRun(got.UserPath, nil, os.Getenv) {
		t.Fatal("offline setting lost")
	}
	client, err := core.Connect(core.Provider(llm.Config{}, got.User, os.Getenv))
	if err != nil || client != nil {
		t.Fatal("offline connector created")
	}
	f := setup(t, ":setup\n2\n0\n? tell me something\n?? pwd\n! pwd\n:quit\n")
	f.localOnly = true
	out = stdout(t, f.loop)
	if f.client != nil || len(f.ai.planned) != 0 || len(f.launches) != 1 || !strings.Contains(out, "Cloud providers are disabled") || !strings.Contains(out, "Explain only") || !strings.Contains(out, "Use :setup") {
		t.Fatal("offline or local-only restrictions failed")
	}
	if _, code := f.machineDecide("show files"); code != exitPlannerError {
		t.Fatal("machine mode did not fail closed")
	}
}

func TestSetupCanceledAfterFailureKeepsSettings(t *testing.T) {
	var calls atomic.Int32
	setupServer(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(429) })
	if err := config.SaveSetup(config.User{Provider: "none", ReadOnly: true, Policy: config.Policy{ProtectedPaths: []string{"/srv/private"}}}, ""); err != nil {
		t.Fatal(err)
	}
	f := setup(t, "2\n"+rand.Text()+"\nr\n\n")
	out := stdout(t, func() { f.handleBuiltin(":setup") })
	if f.client != f.ai || calls.Load() != 2 || !strings.Contains(out, "quota") {
		t.Fatal("failed retry changed active client")
	}
	l, err := config.LoadUser()
	if err != nil || l.User.Provider != "none" || !l.User.ReadOnly || len(l.User.Policy.ProtectedPaths) != 1 {
		t.Fatal("failed setup changed configuration")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(config.UserPath()), "credentials")); !os.IsNotExist(err) {
		t.Fatal("unverified key persisted")
	}
}

func TestDefaultOllamaRecoveryStaysLocal(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	var calls atomic.Int32
	http.DefaultTransport = setupTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.String() != "http://127.0.0.1:11434/api/chat" {
			t.Error("unexpected fallback")
		}
		return nil, syscall.ECONNREFUSED
	})
	for _, name := range []string{"PARRY_PROVIDER", "PARRY_API_BASE", "PARRY_MODEL"} {
		t.Setenv(name, "")
	}
	c, err := core.Connect(llm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.PlanCommand(context.Background(), "show current directory", llm.EnvContext{})
	if err == nil || calls.Load() != 1 {
		t.Fatal("expected a single local failure")
	}
	for _, hint := range []string{":setup", "parry init", "0-GB", "ollama serve", "!"} {
		if !strings.Contains(err.Error(), hint) {
			t.Errorf("missing %s recovery hint", hint)
		}
	}
}

func TestWelcomeAndSignup(t *testing.T) {
	empty := func(string) string { return "" }
	if !firstRun("", nil, empty) || firstRun("file", nil, empty) {
		t.Fatal("bad first run detection")
	}
	for _, k := range []string{"provider", "api-base", "model"} {
		if firstRun("", map[string]bool{k: true}, empty) {
			t.Error(k)
		}
	}
	only := func(k string) func(string) string {
		return func(name string) string {
			if k == name {
				return "set"
			}
			return ""
		}
	}
	for _, k := range []string{"PARRY_PROVIDER", "PARRY_API_BASE", "PARRY_MODEL"} {
		if firstRun("", nil, only(k)) {
			t.Error(k)
		}
	}
	// v0.7.1: a vendor key alone is not a configuration. Parry still defaults
	// to local Ollama, so the welcome must show and name the key it found.
	for _, k := range []string{"GEMINI_API_KEY", "MOONSHOT_API_KEY", "PARRY_API_KEY"} {
		if !firstRun("", nil, only(k)) {
			t.Error("welcome hidden by", k)
		}
	}
	if detectedKey(only("GEMINI_API_KEY")) != "GEMINI_API_KEY" || detectedKey(empty) != "" {
		t.Error("detectedKey")
	}
	f := setup(t, "")
	f.welcome, f.foundKey = true, "GEMINI_API_KEY"
	lines := strings.Split(stdout(t, f.printBanner), "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[1], "parry is a lightweight native terminal") || !strings.Contains(lines[2], "run :setup") ||
		!strings.Contains(lines[3], "Found GEMINI_API_KEY") {
		t.Fatal("welcome missing below banner")
	}
	const link = "https://openrouter.ai/keys"
	if signupLink(link, false) != link || !strings.HasPrefix(signupLink(link, true), "\x1b]8;;"+link) {
		t.Fatal("wrong link rendering")
	}
}
