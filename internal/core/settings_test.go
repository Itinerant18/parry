package core

import (
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/llm"
)

func TestProviderSwitchDropsSavedEndpoint(t *testing.T) {
	saved := config.User{Provider: "openai", Model: "deepseek-chat", APIBase: "https://api.deepseek.com/v1", APIKeyEnv: "DEEPSEEK_API_KEY"}
	t.Setenv("PARRY_API_BASE", "")
	t.Setenv("PARRY_MODEL", "")
	t.Setenv("PARRY_PROVIDER", "")
	t.Setenv(saved.APIKeyEnv, rand.Text())
	cfg := Provider(llm.Config{Provider: "ollama"}, saved, os.Getenv).WithDefaults()
	if cfg.BaseURL != "http://127.0.0.1:11434" || cfg.Model != "qwen2.5-coder:7b" || cfg.APIKey != "" || cfg.APIKeyEnv != "" {
		t.Fatal("local selection inherited cloud settings")
	}
	t.Setenv("PARRY_PROVIDER", "llamacpp")
	cfg = Provider(llm.Config{}, saved, os.Getenv).WithDefaults()
	if cfg.BaseURL != "http://127.0.0.1:8080/v1" || cfg.Model != "local" || cfg.APIKeyEnv != "" {
		t.Fatal("environment selection inherited cloud settings")
	}
}

func TestPresetCredentialsOnlyAtOfficialBase(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, name := range []string{"PARRY_API_KEY", "PARRY_PROVIDER", "PARRY_API_BASE", "PARRY_MODEL"} {
		t.Setenv(name, "")
	}
	want := map[string]string{
		"GEMINI_API_KEY":     "https://generativelanguage.googleapis.com/v1beta",
		"OPENROUTER_API_KEY": "https://openrouter.ai/api/v1",
		"OPENAI_API_KEY":     "https://api.openai.com/v1",
		"ANTHROPIC_API_KEY":  "https://api.anthropic.com/v1",
		"DEEPSEEK_API_KEY":   "https://api.deepseek.com/v1",
		"DASHSCOPE_API_KEY":  "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
		"NVIDIA_API_KEY":     "https://integrate.api.nvidia.com/v1",
		"MOONSHOT_API_KEY":   "https://api.moonshot.ai/v1",
	}
	for i, p := range llm.Presets() {
		if i == 8 {
			if p.Provider != "ollama" || p.KeyEnv != "" || p.Signup != "" {
				t.Error("last choice must be keyless Ollama")
			}
			continue
		}
		if p.BaseURL != want[p.KeyEnv] || !strings.HasPrefix(p.Signup, "https://") {
			t.Errorf("unexpected preset %s", p.Name)
		}
		delete(want, p.KeyEnv)
		t.Run(p.Name, func(t *testing.T) {
			secret := rand.Text()
			t.Setenv(p.KeyEnv, secret)
			u := config.User{Provider: p.Provider, APIBase: p.BaseURL, APIKeyEnv: p.KeyEnv}
			cfg := Provider(llm.Config{}, u, os.Getenv)
			if c, err := Connect(cfg); err != nil || c == nil || cfg.APIKey != secret {
				t.Fatal("official endpoint rejected")
			}
			for _, base := range []string{"https://example.invalid", "http" + p.BaseURL[5:], p.BaseURL + "/proxy", "https://" + strings.Split(p.BaseURL, "/")[2] + ".example.invalid", "https://example.invalid/?" + p.BaseURL} {
				u.APIBase = base
				bad := Provider(llm.Config{}, u, os.Getenv)
				if c, err := Connect(bad); c != nil || err == nil || bad.APIKey != "" || strings.Contains(err.Error(), secret) {
					t.Error("loaded credential for an untrusted destination")
				}
				changed := cfg
				changed.BaseURL = base
				if _, err := llm.NewConnector(changed); err == nil {
					t.Error("connector accepted a retargeted key")
				}
			}
			u.APIBase = p.BaseURL
			t.Setenv(p.KeyEnv, "")
			if err := config.SaveSetup(u, secret); err != nil {
				t.Fatal(err)
			}
			if c, err := Connect(Provider(llm.Config{}, u, os.Getenv)); err != nil || c == nil {
				t.Fatal("stored key rejected by official endpoint")
			}
			u.APIBase = "https://example.invalid"
			if _, err := Connect(Provider(llm.Config{}, u, os.Getenv)); err == nil {
				t.Error("mismatched destination allowed for stored key")
			}
		})
	}
	if len(want) != 0 {
		t.Fatalf("missing presets: %v", want)
	}
}
