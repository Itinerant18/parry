package shell

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsShellOrder(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("SHELL", "/bin/bash")
	for _, name := range []string{"cmd.exe", "powershell.exe", "pwsh.exe"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		if Path() != path {
			t.Fatal("expected", name, "got", Path())
		}
		c := Command(path, "echo ok", dir)
		if name == "cmd.exe" {
			if Name() != "cmd" || !strings.Contains(c.SysProcAttr.CmdLine, "/D /V:OFF /S /C") {
				t.Fatal(c)
			}
		} else if Name() != "powershell" || !strings.Contains(strings.Join(c.Args, " "), "-NoProfile -Command echo ok") {
			t.Fatal(c)
		}
	}
}

func TestNativeCmdFallback(t *testing.T) {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	t.Setenv("PATH", filepath.Dir(path))
	if !strings.EqualFold(Path(), path) {
		t.Fatal(Path())
	}
	c := Command(Path(), "echo hello world", t.TempDir())
	out, err := c.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "hello world" {
		t.Fatal(err, string(out))
	}
}
