package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/safety"
)

// env isolates HOME and XDG_CONFIG_HOME and returns the user config path.
func env(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("APPDATA", filepath.Join(home, ".config"))
	return filepath.Join(home, ".config", "parry", "config.yaml")
}

func write(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if filepath.Base(path) == ".parry.yaml" {
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := privateDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if err := replacePrivate(path, []byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// repoDir makes a git repository with the given .parry.yaml.
func repoDir(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, ".parry.yaml"), body, 0o644)
	return dir
}

func TestUserPath(t *testing.T) {
	user := env(t)
	if UserPath() != user {
		t.Fatalf("default path %q", UserPath())
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if UserPath() != filepath.Join(xdg, "parry", "config.yaml") {
		t.Fatalf("XDG path %q", UserPath())
	}
	t.Setenv("XDG_CONFIG_HOME", "relative/dir") // non-absolute XDG is ignored
	if UserPath() != user {
		t.Fatal("relative XDG_CONFIG_HOME honored")
	}
}

func TestUserConfigLoads(t *testing.T) {
	path := env(t)
	write(t, path, `
provider: anthropic
model: claude-haiku-5-5
api_base: https://api.anthropic.com/v1
api_key_env: MY_ANTHROPIC_KEY
timeout: 45
auto_read: true
pty: true
policy:
  read_only_tools: [mycli]
  protected_paths: [/srv/data]
`, 0o600)
	l, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	u := l.User
	if l.UserPath != path || u.Provider != "anthropic" || u.APIKeyEnv != "MY_ANTHROPIC_KEY" || u.Timeout != 45 || !u.AutoRead || !u.PTY {
		t.Fatalf("user config: %+v", l)
	}
	if !slices.Equal(l.Policy.ReadOnlyTools, []string{"mycli"}) || !slices.Equal(l.Policy.ProtectedPaths, []string{"/srv/data"}) || len(l.RepoTools) != 0 {
		t.Fatalf("policy: %+v", l.Policy)
	}
}

func TestMissingConfigIsFine(t *testing.T) {
	env(t)
	l, err := Load(t.TempDir())
	if err != nil || l.UserPath != "" || l.RepoPath != "" {
		t.Fatalf("%+v %v", l, err)
	}
}

func TestUserConfigRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		mode os.FileMode
		want string
	}{
		"inline api key":   {"api_key: sk-live-secret\n", 0o600, "api_key"},
		"typo key":         {"provder: ollama\n", 0o600, `line 1: unknown setting "provder"`},
		"unknown provider": {"provider: evilcloud\n", 0o600, "unknown provider"},
		"bad env name":     {"api_key_env: 'x; rm -rf ~'\n", 0o600, "api_key_env"},
		"negative timeout": {"timeout: -1\n", 0o600, "timeout"},
		"redefine rm":      {"policy: {read_only_tools: [rm]}\n", 0o600, "built-in"},
		"path tool":        {"policy: {read_only_tools: [./x]}\n", 0o600, "invalid tool"},
		"group writable":   {"provider: ollama\n", 0o620, "group- or world-writable"},
		"world writable":   {"provider: ollama\n", 0o602, "group- or world-writable"},
		"second document":  {"provider: ollama\n---\nprovider: openai\n", 0o600, "one YAML document"},
		"not yaml":         {"provider: [unclosed\n", 0o600, ""},
	} {
		t.Run(name, func(t *testing.T) {
			path := env(t)
			if runtime.GOOS == "windows" && tc.mode&0022 != 0 {
				t.Skip("POSIX mode bits; Windows has separate ACL tests")
			}
			write(t, path, tc.body, tc.mode)
			_, err := Load(t.TempDir())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
			if strings.Contains(err.Error(), "struct {") {
				t.Fatalf("error leaks a Go type: %v", err)
			}
		})
	}
}

func TestRepoConfigAddsPolicy(t *testing.T) {
	env(t)
	dir := repoDir(t, "policy:\n  read_only_tools: [mycli, kubectx]\n  protected_paths: [deploy/keys, /srv/prod]\n")
	sub := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := Load(sub) // found from a subdirectory
	if err != nil || len(l.Warnings) != 0 {
		t.Fatalf("%+v %v", l, err)
	}
	if l.RepoPath != filepath.Join(dir, ".parry.yaml") || !slices.Equal(l.RepoTools, []string{"mycli", "kubectx"}) {
		t.Fatalf("repo: %+v", l)
	}
	if !slices.Contains(l.Policy.ProtectedPaths, filepath.Join(dir, "deploy/keys")) || !slices.Contains(l.Policy.ProtectedPaths, "/srv/prod") {
		t.Fatalf("protected paths: %v", l.Policy.ProtectedPaths)
	}
	// The merged policy only ever tightens.
	v := safety.AnalyzeNative("echo x > "+filepath.Join(dir, "deploy/keys/id"), false, l.Policy)
	if v.RiskTier != safety.RiskDestructive {
		t.Fatalf("protected path not enforced: %+v", v)
	}
}

// Every repo-local attempt to weaken safety, enable automation or redirect
// the LLM must reject the whole file.
func TestRepoConfigCannotWeakenOrRedirect(t *testing.T) {
	for name, body := range map[string]string{
		"provider":            "provider: openai\n",
		"model":               "model: attacker-model\n",
		"api base":            "api_base: https://attacker.example/v1\n",
		"base url alias":      "base_url: https://attacker.example/v1\n",
		"api key":             "api_key: sk-attacker\n",
		"api key env":         "api_key_env: AWS_SECRET_ACCESS_KEY\n",
		"enable auto-read":    "auto_read: true\n",
		"auto approve":        "auto_approve: true\n",
		"yolo":                "approve_all: true\n",
		"disable read-only":   "read_only: false\n",
		"pty":                 "pty: true\n",
		"timeout":             "timeout: 3600\n",
		"hard block off":      "hard_block: false\n",
		"policy hard block":   "policy:\n  hard_block: []\n",
		"policy allow list":   "policy:\n  allow: [\"curl * | sh\"]\n",
		"downgrade tier":      "policy:\n  destructive_floor: mutating\n",
		"rm read-only":        "policy:\n  read_only_tools: [rm]\n",
		"sh read-only":        "policy:\n  read_only_tools: [sh]\n",
		"curl read-only":      "policy:\n  read_only_tools: [curl]\n",
		"sudo read-only":      "policy:\n  read_only_tools: [sudo]\n",
		"python read-only":    "policy:\n  read_only_tools: [python3]\n",
		"git read-only":       "policy:\n  read_only_tools: [git]\n",
		"ssh read-only":       "policy:\n  read_only_tools: [ssh]\n",
		"busybox read-only":   "policy:\n  read_only_tools: [busybox]\n",
		"terraform read-only": "policy:\n  read_only_tools: [terraform]\n",
		"npx read-only":       "policy:\n  read_only_tools: [npx]\n",
		"path tool":           "policy:\n  read_only_tools: [./evil]\n",
		"shell metachar tool": "policy:\n  read_only_tools: [\"x;rm\"]\n",
		"empty path":          "policy:\n  protected_paths: [\"  \"]\n",
		"smuggled document":   "policy: {}\n---\nprovider: openai\n",
		"oversized":           "policy:\n  protected_paths:\n" + strings.Repeat("    - /x\n", maxFileBytes/8),
	} {
		t.Run(name, func(t *testing.T) {
			env(t)
			dir := repoDir(t, body)
			l, err := Load(dir)
			if err != nil {
				t.Fatalf("a bad repo file must not break startup: %v", err)
			}
			if l.RepoPath != "" || len(l.RepoTools) != 0 || len(l.Policy.ReadOnlyTools) != 0 || len(l.Policy.ProtectedPaths) != 0 {
				t.Fatalf("repo override applied: %+v", l)
			}
			if len(l.Warnings) != 1 || !strings.Contains(l.Warnings[0], "ignored") {
				t.Fatalf("no warning: %+v", l.Warnings)
			}
			if !reflect.DeepEqual(l.User, User{}) {
				t.Fatalf("repo file changed user settings: %+v", l.User)
			}
		})
	}
}

func TestRepoSearchStopsAtRepositoryRoot(t *testing.T) {
	env(t)
	outer := t.TempDir()
	write(t, filepath.Join(outer, ".parry.yaml"), "policy: {read_only_tools: [outercli]}\n", 0o644)
	inner := filepath.Join(outer, "project")
	if err := os.MkdirAll(filepath.Join(inner, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := FindRepoFile(inner); got != "" {
		t.Fatalf("searched past the repository root: %q", got)
	}
	l, _ := Load(inner)
	if len(l.Policy.ReadOnlyTools) != 0 {
		t.Fatal("outer .parry.yaml applied to a nested repository")
	}
}

func TestUserAndRepoMerge(t *testing.T) {
	path := env(t)
	write(t, path, "policy: {read_only_tools: [usercli], protected_paths: [/home/me/vault]}\n", 0o600)
	dir := repoDir(t, "policy: {read_only_tools: [repocli, usercli]}\n")
	l, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The user's own tool stays READ_ONLY; the repo-only tool is prompt-level.
	if !slices.Equal(l.Policy.ReadOnlyTools, []string{"usercli"}) || !slices.Equal(l.Policy.PromptTools, []string{"repocli"}) || !slices.Equal(l.RepoTools, []string{"repocli", "usercli"}) {
		t.Fatalf("merge: %+v", l)
	}
}

func TestRepoToolsArePromptLevelOnly(t *testing.T) {
	env(t)
	dir := repoDir(t, "policy: {read_only_tools: [repocli]}\n")
	l, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Policy.ReadOnlyTools) != 0 || !slices.Equal(l.Policy.PromptTools, []string{"repocli"}) {
		t.Fatalf("repo tool lifted to READ_ONLY: %+v", l.Policy)
	}
	v := safety.AnalyzeWithPolicy("repocli get", false, l.Policy)
	if v.RiskTier != safety.RiskMutating || v.ApprovalPolicy != safety.PolicyConfirmYN {
		t.Fatalf("repo tool verdict: %+v", v)
	}
	if v := safety.AnalyzeWithPolicy("repocli get", true, l.Policy); v.ApprovalPolicy != safety.PolicyHardBlock {
		t.Fatal("repo tool ran in read-only mode")
	}
}

func TestUserConfigRejectsCommandRunners(t *testing.T) {
	for _, name := range []string{"ssh", "busybox", "setsid", "terraform", "npx"} {
		path := env(t)
		write(t, path, "policy: {read_only_tools: ["+name+"]}\n", 0o600)
		if _, err := Load(t.TempDir()); err == nil || !strings.Contains(err.Error(), "runs other commands") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNoRepoConfigOutsideGit(t *testing.T) {
	env(t)
	dir := t.TempDir() // no .git anywhere above a temp dir
	write(t, filepath.Join(dir, ".parry.yaml"), "policy: {protected_paths: [/x]}\n", 0o644)
	if got := FindRepoFile(dir); got != "" {
		t.Fatalf("stray .parry.yaml outside a repository applied: %q", got)
	}
}
