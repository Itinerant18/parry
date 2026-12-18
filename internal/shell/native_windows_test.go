package shell

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestPowerShell7WinsEvenWhenLegacyIsFirstOnPath(t *testing.T) {
	legacy, modern := t.TempDir(), t.TempDir()
	t.Setenv("PATH", legacy+";"+modern)
	want := filepath.Join(modern, "pwsh.exe")
	for _, path := range []string{filepath.Join(legacy, "powershell.exe"), want} {
		if err := os.WriteFile(path, []byte("image"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := Path(); got != want {
		t.Fatalf("selected %q, want %q", got, want)
	}
}

func TestStorePowerShellAlias(t *testing.T) {
	target := filepath.Join(t.TempDir(), "pwsh.exe")
	data := make([]byte, 12)
	binary.LittleEndian.PutUint32(data, 0x8000001b)
	for _, u := range utf16.Encode([]rune("Microsoft.PowerShell_8wekyb3d8bbwe\x00app\x00" + target + "\x00")) {
		data = binary.LittleEndian.AppendUint16(data, u)
	}
	if aliasTarget(data) != target || aliasTarget(data[:len(data)-2]) != "" || aliasTarget(data[:4]) != "" {
		t.Fatal("unexpected alias target or accepted truncated reparse data")
	}
}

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
