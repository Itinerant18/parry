package llm

import (
	"fmt"
	"strings"
)

// Preset is a menu entry and the authority for its vendor credential.
// Compatible providers share the OpenAI wire format, never credentials.
type Preset struct {
	Name, Provider, Model, BaseURL, KeyEnv, Signup string
}

var presets = [...]Preset{
	{"Gemini", "gemini", "gemini-3.8-flash", "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY", "https://aistudio.google.com/apikey"},
	{"OpenRouter", "openai", "openai/gpt-oss-20b", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "https://openrouter.ai/keys"},
	{"OpenAI / ChatGPT", "openai", "gpt-4o-mini", "https://api.openai.com/v1", "OPENAI_API_KEY", "https://platform.openai.com/api-keys"},
	{"Anthropic / Claude", "anthropic", "claude-haiku-5-5", "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY", "https://console.anthropic.com/settings/keys"},
	{"DeepSeek", "openai", "deepseek-chat", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY", "https://platform.deepseek.com/api_keys"},
	{"Qwen / DashScope", "openai", "qwen-turbo", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_API_KEY", "https://dashscope.console.aliyun.com/apiKey"},
	{"NVIDIA NIM", "openai", "nvidia/nemotron-3.5-lightning-30b-a3b", "https://integrate.api.nvidia.com/v1", "NVIDIA_API_KEY", "https://build.nvidia.com/"},
	{"Kimi / Moonshot", "openai", "kimi-k3.1-pro", "https://api.moonshot.ai/v1", "MOONSHOT_API_KEY", "https://platform.moonshot.ai/console/api-keys"},
	{"Local Ollama", "ollama", "qwen2.5-coder:7b", "http://localhost:11434", "", ""},
}

// Presets returns a copy so callers cannot change a key's destination.
func Presets() [len(presets)]Preset { return presets }

var cloudDefaults = map[string]Preset{
	"gemini": presets[0], "openai": presets[2], "anthropic": presets[3],
}

// CheckKeyEndpoint checks the complete HTTPS base before looking up a
// named vendor key, and again when constructing the transport. A custom
// endpoint can still use a separate user-defined credential variable.
func (cfg Config) CheckKeyEndpoint() error {
	if cfg.APIKeyEnv == "" {
		return nil
	}
	for _, p := range presets {
		if p.KeyEnv != cfg.APIKeyEnv {
			continue
		}
		base := strings.TrimRight(cfg.BaseURL, "/")
		if base == "" {
			base = cloudDefaults[strings.ToLower(cfg.Provider)].BaseURL
		}
		if !strings.EqualFold(cfg.Provider, p.Provider) || base != p.BaseURL {
			return fmt.Errorf("%s is restricted to %s", p.KeyEnv, p.BaseURL)
		}
	}
	return nil
}
