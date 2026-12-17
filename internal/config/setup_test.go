//go:build unix

package config

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPrivateSetupFiles(t *testing.T) {
	path := env(t)
	dir := filepath.Dir(path)
	first, second := rand.Text(), rand.Text()
	u := User{Provider: "gemini", Model: "flash", APIKeyEnv: "GEMINI_API_KEY", APIBase: "https://generativelanguage.googleapis.com/v1beta", ReadOnly: true}
	t.Setenv(u.APIKeyEnv, "")
	if err := SaveSetup(u, first); err != nil {
		t.Fatal(err)
	}
	for name, perm := range map[string]os.FileMode{dir: 0o700, path: 0o600, filepath.Join(dir, "credentials"): 0o600} {
		info, err := os.Lstat(name)
		if err != nil || info.Mode().Perm() != perm || !owned(info) {
			t.Errorf("wrong permissions on %s", name)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), first) || !strings.Contains(string(data), "api_key_env: GEMINI_API_KEY") {
		t.Fatal("config did not separate settings from credentials")
	}
	loaded, err := LoadUser()
	if err != nil || loaded.User.APIBase != u.APIBase || !loaded.User.ReadOnly {
		t.Fatalf("round trip failed: %v", err)
	}
	if err := SaveSetup(User{Provider: "openai", APIKeyEnv: "NVIDIA_API_KEY"}, second); err != nil {
		t.Fatal(err)
	}
	if err := SaveSetup(User{Provider: "none"}, ""); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil || string(data) != "provider: none\n" {
		t.Fatal("offline config should be minimal")
	}
	for name, want := range map[string]string{"GEMINI_API_KEY": first, "NVIDIA_API_KEY": second} {
		t.Setenv(name, "")
		got, err := Credential(name)
		if err != nil || got != want || os.Getenv(name) != "" {
			t.Fatal("stored credential lost or exported")
		}
		t.Setenv(name, rand.Text())
		if got, err = Credential(name); err != nil || got != os.Getenv(name) {
			t.Fatal("environment did not take precedence")
		}
	}
}

type foreignFile struct{ os.FileInfo }

func (f foreignFile) Sys() any { return &syscall.Stat_t{Uid: uint32(os.Getuid() + 1), Nlink: 1} }

func TestUnsafeCredentialsFailClosed(t *testing.T) {
	const name = "DEEPSEEK_API_KEY"
	t.Setenv(name, "")
	for _, tc := range []string{"group", "world", "directory", "hardlink", "symlink", "malformed", "oversize", "owner"} {
		t.Run(tc, func(t *testing.T) {
			dir := filepath.Dir(env(t))
			path := filepath.Join(dir, "credentials")
			value := rand.Text()
			write(t, path, `{"DEEPSEEK_API_KEY":"`+value+`"}`, 0o600)
			var err error
			switch tc {
			case "group":
				err = os.Chmod(path, 0o640)
			case "world":
				err = os.Chmod(path, 0o604)
			case "directory":
				err = os.Chmod(dir, 0o755)
			case "hardlink":
				err = os.Link(path, path+".other")
			case "symlink":
				if err = os.Rename(path, path+".other"); err == nil {
					err = os.Symlink(path+".other", path)
				}
			case "malformed":
				write(t, path, value, 0o600)
			case "oversize":
				write(t, path, strings.Repeat(" ", maxFileBytes+1), 0o600)
			case "owner":
				info, err := os.Stat(path)
				if err != nil || checkPrivate(foreignFile{info}, false) == nil {
					t.Fatal("accepted foreign owner")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := Credential(name)
			if got != "" || err == nil || strings.Contains(err.Error(), value) {
				t.Fatal("unsafe credentials accepted or disclosed")
			}
			t.Setenv(name, rand.Text())
			if got, err := Credential(name); err != nil || got != os.Getenv(name) {
				t.Fatal("read unsafe file despite exported key")
			}
		})
	}
}

func TestRepoCannotReconfigureSetup(t *testing.T) {
	env(t)
	u := User{Provider: "openai", APIBase: "https://openrouter.ai/api/v1", APIKeyEnv: "OPENROUTER_API_KEY"}
	if err := SaveSetup(u, ""); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"base_url: https://example.invalid", "api_base: https://example.invalid", "api_key_env: NVIDIA_API_KEY", "provider: none"} {
		l, err := Load(repoDir(t, body))
		if err != nil || len(l.Warnings) != 1 || l.User.APIBase != u.APIBase || l.User.Provider != u.Provider || l.User.APIKeyEnv != u.APIKeyEnv {
			t.Fatal("project changed provider settings")
		}
	}
}
