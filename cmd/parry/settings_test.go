package main

import (
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/llm"
	"github.com/Itinerant18/parry/internal/safety"
)

func TestSettingsPrecedence(t *testing.T) {
	user := config.User{Provider: "anthropic", Model: "file-model", APIBase: "https://file.example/v1", APIKeyEnv: "MY_KEY", Timeout: 45, AutoRead: true, ReadOnly: true, PTY: true}
	env := map[string]string{"MY_KEY": "from-named-env"}
	getenv := func(k string) string { return env[k] }

	r := resolveSettings(cliFlags{timeout: 30, set: map[string]bool{}}, user, getenv)
	if r.llm.Provider != "anthropic" || r.llm.Model != "file-model" || r.llm.BaseURL != "https://file.example/v1" || r.llm.APIKey != "from-named-env" {
		t.Fatalf("config file not applied: %+v", r.llm)
	}
	if r.timeout != 45 || !r.autoRead || !r.readOnly || !r.usePTY {
		t.Fatalf("config bools/timeout: %+v", r)
	}

	env["PARRY_PROVIDER"], env["PARRY_MODEL"], env["PARRY_API_KEY"] = "gemini", "env-model", "parry-key"
	r = resolveSettings(cliFlags{timeout: 30, set: map[string]bool{}}, user, getenv)
	// The file's api_key_env no longer applies (provider changed); PARRY_API_KEY
	// is picked up later by llm.Config.WithDefaults.
	if r.llm.Provider != "gemini" || r.llm.Model != "env-model" || r.llm.APIKey != "" {
		t.Fatalf("environment must beat the config file: %+v", r.llm)
	}

	r = resolveSettings(cliFlags{provider: "ollama", model: "flag-model", timeout: 10, autoRead: false, readOnly: false,
		set: map[string]bool{"timeout": true, "auto-read": true, "read-only": true}}, user, getenv)
	if r.llm.Provider != "ollama" || r.llm.Model != "flag-model" || r.timeout != 10 || r.autoRead || r.readOnly || !r.usePTY {
		t.Fatalf("explicit flags must win: %+v", r)
	}

	if r := resolveSettings(cliFlags{timeout: 30, set: map[string]bool{}}, config.User{}, func(string) string { return "" }); r.timeout != 30 || r.llm.APIKey != "" {
		t.Fatalf("defaults: %+v", r)
	}
}

func TestRepoToolsNeverAutoRun(t *testing.T) {
	f := setup(t, "") // EOF denies prompts
	f.policy = safety.Policy{ReadOnlyTools: []string{"usercli"}, PromptTools: []string{"repocli"}}
	f.repoTools = []string{"repocli"}
	f.setAutoRead(true)
	stdout(t, func() {
		f.handleShellCommand("x", "repocli get", "ai", "")
	})
	if len(f.launches) != 0 {
		t.Fatal("repo-declared tool auto-ran")
	}
	out := stdout(t, func() { f.handleShellCommand("x", "usercli get", "ai", "") })
	if len(f.launches) != 1 || !f.launches[0].readonly {
		t.Fatalf("user-declared tool should auto-run sandboxed: %+v\n%s", f.launches, out)
	}
	// Without the policy the same tool is UNKNOWN and needs CONFIRM.
	g := setup(t, "")
	g.setAutoRead(true)
	stdout(t, func() { g.handleShellCommand("x", "usercli get", "ai", "") })
	if len(g.launches) != 0 {
		t.Fatal("unknown tool ran without policy")
	}
	// Machine mode applies the same rule.
	m := setup(t, "").withCapture()
	m.policy, m.repoTools = safety.Policy{PromptTools: []string{"repocli"}}, []string{"repocli"}
	m.setAutoRead(true)
	m.ai.plan = llm.CommandPlan{Command: ptr("repocli get")}
	r, code, _ := machineRun(t, m)
	if code != exitNeedsApproval || r.RiskTier != safety.RiskMutating || len(m.launches) != 0 {
		t.Fatalf("machine ran a repo tool: %d %+v", code, r)
	}
}

func TestProtectedPathPolicyEscalatesApproval(t *testing.T) {
	f := setup(t, "y\n") // a y/N answer is not enough for DESTRUCTIVE
	f.policy = safety.Policy{ProtectedPaths: []string{"/srv/prod"}}
	f.results = []exec.Result{{}}
	out := stdout(t, func() { f.handleShellCommand("x", "echo hi > /srv/prod/flag", "ai", "") })
	if len(f.launches) != 0 || !strings.Contains(out, "[DESTRUCTIVE]") {
		t.Fatalf("protected path not enforced at the approval gate: %+v\n%s", f.launches, out)
	}
}

func TestAPIKeyEnvStaysWithItsProvider(t *testing.T) {
	user := config.User{Provider: "anthropic", APIKeyEnv: "MY_ANTHROPIC_KEY"}
	env := map[string]string{"MY_ANTHROPIC_KEY": "anthropic-secret"}
	getenv := func(k string) string { return env[k] }
	if r := resolveSettings(cliFlags{timeout: 30, set: map[string]bool{}}, user, getenv); r.llm.APIKey != "anthropic-secret" {
		t.Fatal("key not applied to its own provider")
	}
	for name, f := range map[string]cliFlags{
		"provider flag": {provider: "gemini", timeout: 30, set: map[string]bool{}},
		"base flag":     {apiBase: "https://elsewhere.example/v1", timeout: 30, set: map[string]bool{}},
	} {
		if r := resolveSettings(f, user, getenv); r.llm.APIKey != "" {
			t.Errorf("%s: anthropic key sent to %s %s", name, r.llm.Provider, r.llm.BaseURL)
		}
	}
	env["PARRY_PROVIDER"] = "gemini"
	if r := resolveSettings(cliFlags{timeout: 30, set: map[string]bool{}}, user, getenv); r.llm.APIKey != "" {
		t.Fatal("anthropic key sent to gemini via PARRY_PROVIDER")
	}
}

func TestDiscoveryUsesTheAutoRunGate(t *testing.T) {
	for name, discovery := range map[string]string{
		"network client": "curl -s https://x.test/list",
		"repo tool":      "repocli list",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, "y\n")
			f.policy, f.repoTools = safety.Policy{ReadOnlyTools: []string{"repocli"}}, []string{"repocli"}
			f.ai.plan = llm.CommandPlan{Command: ptr("docker stop <targets>"), IsTwoPhase: true, DiscoveryCommand: ptr(discovery)}
			f.ai.plan.Command = ptr("docker stop web")
			out := stdout(t, func() { f.handleAIIntent("stop containers", "stop containers") })
			if len(f.launches) != 0 || !strings.Contains(out, "Discovery runs unprompted") {
				t.Fatalf("discovery ran: %+v\n%s", f.launches, out)
			}
		})
	}
}
