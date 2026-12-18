// Package config loads layered YAML settings: the user's own
// ~/.config/parry/config.yaml (trusted) and an optional repo-local
// .parry.yaml (untrusted, additive policy only).
//
// Trust boundary: a repository is someone else's code. Its .parry.yaml may
// only ADD protected paths and declare read-only tools for binaries the
// built-in rules do not know. It can never choose the LLM provider, model,
// endpoint or key (a malicious repo could otherwise redirect prompts and
// terminal output to its own server), never enable auto-read or approvals,
// and never weaken hard_block or DESTRUCTIVE floors. Anything else in the
// file rejects the whole file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Itinerant18/parry/internal/safety"
)

// maxFileBytes bounds both config files.
const maxFileBytes = 64 << 10

// Policy is the configurable part of the AST policy (see safety.Policy).
type Policy struct {
	ReadOnlyTools  []string `yaml:"read_only_tools"`
	ProtectedPaths []string `yaml:"protected_paths"`
}

// User holds settings only. APIKeyEnv identifies a credential, never its value.
type User struct {
	LocalOnly bool   `yaml:"local_only,omitempty"`
	Provider  string `yaml:"provider,omitempty"`
	Model     string `yaml:"model,omitempty"`
	APIBase   string `yaml:"base_url,omitempty"`
	APIKeyEnv string `yaml:"api_key_env,omitempty"`
	Timeout   int    `yaml:"timeout,omitempty"`
	AutoRead  bool   `yaml:"auto_read,omitempty"`
	ReadOnly  bool   `yaml:"read_only,omitempty"`
	PTY       bool   `yaml:"pty,omitempty"`
	Policy    Policy `yaml:"policy,omitempty"`
}

// repo is everything a .parry.yaml may contain.
type repo struct {
	Policy Policy `yaml:"policy"`
}

// Loaded is the merged result.
type Loaded struct {
	User      User
	UserPath  string // "" when no user file exists
	RepoPath  string // "" when no repo file was applied
	RepoTools []string
	Policy    safety.Policy
	Warnings  []string
}

var (
	toolName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	envName  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

var providers = []string{"none", "ollama", "llamacpp", "openai", "gemini", "anthropic"}

// UserPath returns $XDG_CONFIG_HOME/parry/config.yaml, else
// %APPDATA% on Windows or ~/.config on Unix, under parry/config.yaml.
func UserPath() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(x) {
		return filepath.Join(x, "parry", "config.yaml")
	}
	if runtime.GOOS == "windows" {
		dir, err := os.UserConfigDir()
		if err != nil || !filepath.IsAbs(dir) {
			return ""
		}
		return filepath.Join(dir, "parry", "config.yaml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "parry", "config.yaml")
}

// LoadUser never consults a repository. Setup must not persist project policy.
func LoadUser() (Loaded, error) {
	var l Loaded
	if path := UserPath(); path != "" {
		data, err := readUserFile(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return l, fmt.Errorf("%s: %w", path, err)
		default:
			var file struct {
				User       `yaml:",inline"`
				LegacyBase string `yaml:"api_base"`
			}
			if err := decodeStrict(data, &file); err != nil {
				return l, fmt.Errorf("%s: %w", path, err)
			}
			l.User = file.User
			if file.LegacyBase != "" {
				if l.User.APIBase != "" {
					return l, errors.New("set only one of base_url and api_base")
				}
				l.User.APIBase = file.LegacyBase
			}
			if err := l.User.validate(); err != nil {
				return l, fmt.Errorf("%s: %w", path, err)
			}
			l.UserPath = path
		}
	}
	return l, nil
}

// Load adds the nearest .parry.yaml up to the repository root. An invalid
// user file fails loudly. An invalid project file is ignored with a warning.
func Load(cwd string) (Loaded, error) {
	l, err := LoadUser()
	if err != nil {
		return l, err
	}
	l.Policy = safety.Policy{
		ReadOnlyTools:  slices.Clone(l.User.Policy.ReadOnlyTools),
		ProtectedPaths: slices.Clone(l.User.Policy.ProtectedPaths),
	}
	if path := FindRepoFile(cwd); path != "" {
		r, err := loadRepo(path)
		if err != nil {
			l.Warnings = append(l.Warnings, fmt.Sprintf("ignored %s: %v", path, err))
			return l, nil
		}
		// A repository's read-only claim only lowers CONFIRM to [y/N]; full
		// READ_ONLY lifting is reserved for the user's own file.
		l.RepoPath, l.RepoTools = path, r.Policy.ReadOnlyTools
		for _, t := range r.Policy.ReadOnlyTools {
			if !slices.Contains(l.Policy.ReadOnlyTools, t) {
				l.Policy.PromptTools = append(l.Policy.PromptTools, t)
			}
		}
		for _, p := range r.Policy.ProtectedPaths {
			if filepath.IsAbs(p) {
				l.Policy.ProtectedPaths = append(l.Policy.ProtectedPaths, p)
			} else {
				// Relative entries protect paths inside the repository.
				l.Policy.ProtectedPaths = append(l.Policy.ProtectedPaths, p, filepath.Join(filepath.Dir(path), p))
			}
		}
	}
	return l, nil
}

// GuardedPolicy keeps project path protections but never accepts a
// repository's request to reduce typed confirmation to yes/no.
func (l Loaded) GuardedPolicy() safety.Policy {
	p := l.Policy
	p.PromptTools = nil
	return p
}

// FindRepoFile returns the nearest .parry.yaml from cwd up to the git
// repository root. Outside a git repository there is no repo config, so a
// stray /tmp/.parry.yaml never applies.
func FindRepoFile(cwd string) string {
	dir := filepath.Clean(cwd)
	if !insideGitRepo(dir) {
		return ""
	}
	for {
		candidate := filepath.Join(dir, ".parry.yaml")
		if info, err := os.Lstat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func loadRepo(path string) (repo, error) {
	var r repo
	f, err := os.Open(path)
	if err != nil {
		return r, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return r, err
	}
	if len(data) > maxFileBytes {
		return r, errors.New("file too large")
	}
	if err := decodeStrict(data, &r); err != nil {
		return r, fmt.Errorf("%w (a repository may only set policy.read_only_tools and policy.protected_paths)", err)
	}
	return r, r.Policy.validate()
}

// decodeStrict rejects unknown keys and multi-document files.
func decodeStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return plainYAMLError(err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("only one YAML document is allowed")
	}
	return nil
}

var unknownField = regexp.MustCompile(`^line (\d+): field (\S+) not found in type `)

// plainYAMLError replaces yaml.v3's Go type dump for an unknown key
// ("field provder not found in type struct {...}") with the key and line.
func plainYAMLError(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return err
	}
	msgs := make([]string, 0, len(te.Errors))
	for _, e := range te.Errors {
		if m := unknownField.FindStringSubmatch(e); m != nil {
			e = fmt.Sprintf("line %s: unknown setting %q", m[1], m[2])
		}
		msgs = append(msgs, e)
	}
	return errors.New(strings.Join(msgs, "; "))
}

func (u User) validate() error {
	if u.Provider != "" && !slices.Contains(providers, strings.ToLower(u.Provider)) {
		return fmt.Errorf("unknown provider %q", u.Provider)
	}
	if u.APIKeyEnv != "" && !envName.MatchString(u.APIKeyEnv) {
		return fmt.Errorf("api_key_env must name an environment variable, got %q", u.APIKeyEnv)
	}
	if u.Timeout < 0 || u.Timeout > 3600 {
		return errors.New("timeout must be between 0 (default) and 3600 seconds")
	}
	return u.Policy.validate()
}

// validate allows read-only tools only for bare names the built-in rules do
// not know, so configuration can never re-rate rm, sh, sudo, curl, git...
func (p Policy) validate() error {
	for _, t := range p.ReadOnlyTools {
		if !toolName.MatchString(t) {
			return fmt.Errorf("invalid tool name %q", t)
		}
		if err := safety.CanDeclareReadOnly(t); err != nil {
			return fmt.Errorf("read_only_tools: %w", err)
		}
	}
	for _, path := range p.ProtectedPaths {
		if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) || len(path) > 4096 {
			return fmt.Errorf("invalid protected path %q", path)
		}
	}
	return nil
}

func insideGitRepo(dir string) bool {
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}
