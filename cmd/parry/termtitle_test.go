package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestTerminalTitle(t *testing.T) {
	if got, want := terminalTitle(filepath.Join("x", "parry")), "\x1b]0;parry — parry\x07"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	// Control characters in a folder name cannot end or inject sequences.
	got := terminalTitle(filepath.Join("x", "ev\x1b]0;pwn\x07il\n"))
	if strings.Count(got, "\x1b") != 1 || strings.Count(got, "\x07") != 1 || strings.Contains(got, "\n") {
		t.Fatalf("unsanitized title %q", got)
	}
}

func TestCwdSequence(t *testing.T) {
	if got, want := cwdSequence("windows", "h", `C:\workspace\parry`), "\x1b]9;9;C:\\workspace\\parry\x07"; got != want {
		t.Fatalf("OSC 9;9 %q want %q", got, want)
	}
	got := cwdSequence("linux", "box", "/home/u/my dir/100%/é#?")
	want := "\x1b]7;file://box/home/u/my%20dir/100%25/%C3%A9%23%3F\x07"
	if got != want {
		t.Fatalf("OSC 7 %q want %q", got, want)
	}
	if got := cwdSequence("windows", "h", "C:\\a\x1b\x07b"); strings.Count(got, "\x1b") != 1 {
		t.Fatalf("unsanitized OSC 9;9 %q", got)
	}
}

func TestSyncTerminalOnlyOnTTYAndChange(t *testing.T) {
	out := stdout(t, func() {
		s := &session{cwd: "/a/b"} // not a TTY (pipes, --json, tests): silent
		s.syncTerminal("linux")
	})
	if out != "" {
		t.Fatalf("non-TTY emitted %q", out)
	}
	out = stdout(t, func() {
		s := &session{cwd: "/a/b", tty: true}
		s.syncTerminal("linux")
		s.syncTerminal("linux") // unchanged: no repeat
		s.cwd = "/a"
		s.syncTerminal("linux")
	})
	if strings.Count(out, "\x1b]0;") != 2 || strings.Count(out, "\x1b]7;") != 2 {
		t.Fatalf("want 2 titles and 2 cwd reports, got %q", out)
	}
}

func TestHighlightPathKeepsText(t *testing.T) {
	for _, p := range []string{"~/w/s/parry", `C:\...\parry`, "/", "~"} {
		if got := stripANSI(highlightPath(p)); got != p {
			t.Errorf("highlightPath(%q) text = %q", p, got)
		}
	}
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

func stripANSI(s string) string { return ansiRE.ReplaceAllString(s, "") }

func TestEnterDir(t *testing.T) {
	orig, _ := os.Getwd()
	defer func() { _ = os.Chdir(orig) }()
	dir := t.TempDir()
	if err := enterDir(dir); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.Getwd(); filepath.Base(got) != filepath.Base(dir) {
		t.Fatalf("cwd %q, want %q", got, dir)
	}
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{filepath.Join(dir, "missing"), file} {
		if enterDir(bad) == nil {
			t.Errorf("enterDir(%q) accepted a non-directory", bad)
		}
	}
}
