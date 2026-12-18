package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Itinerant18/parry/internal/audit"
)

func TestShortPath(t *testing.T) {
	for _, tc := range []struct{ p, home, want string }{
		{"/home/u", "/home/u", "~"},
		{"/home/u/src", "/home/u", "~/src"},
		{"/home/u/work/smart/parry", "/home/u", "~/w/s/parry"},
		{"/home/u/.config/nvim/lua", "/home/u", "~/.c/n/lua"},
		{"/mnt/c/workspace/parry", "/home/u", "/m/c/w/parry"},
		{"/tmp", "/home/u", "/tmp"},
		{"/home/user2/x", "/home/u", "/h/u/x"}, // not under home: no ~
	} {
		if got := shortPath(tc.p, tc.home); got != tc.want {
			t.Errorf("shortPath(%q) = %q, want %q", tc.p, got, tc.want)
		}
	}
}

func TestGitBranch(t *testing.T) {
	root := t.TempDir()
	write := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	repo := filepath.Join(root, "repo")
	write(filepath.Join(repo, ".git", "HEAD"), "ref: refs/heads/feature/x\n")
	sub := filepath.Join(repo, "a", "b")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := gitBranch(sub); got != "feature/x" {
		t.Errorf("parent repo: %q", got)
	}
	detached := filepath.Join(root, "det")
	write(filepath.Join(detached, ".git", "HEAD"), "0123456789abcdef0123456789abcdef01234567\n")
	if got := gitBranch(detached); got != "0123456" {
		t.Errorf("detached: %q", got)
	}
	wt := filepath.Join(root, "wt")
	write(filepath.Join(root, "gd", "HEAD"), "ref: refs/heads/wt-branch\n")
	write(filepath.Join(wt, ".git"), "gitdir: ../gd\n")
	if got := gitBranch(wt); got != "wt-branch" {
		t.Errorf("worktree: %q", got)
	}
	if got := gitBranch(filepath.Join(root, "none")); got != "" {
		t.Errorf("no repo: %q", got)
	}
}

func TestRecallHistoryMergesAuditAndTyped(t *testing.T) {
	l := &audit.Logger{Path: filepath.Join(t.TempDir(), "audit.jsonl")}
	for _, c := range []string{"git status", "ls"} {
		if err := l.Log(audit.Entry{Route: "shell", Command: c, Approved: true}); err != nil {
			t.Fatal(err)
		}
	}
	s := &session{auditLogger: l, typed: []string{"show big files", "git status"}}
	want := []string{"ls", "show big files", "git status"}
	if got := s.recallHistory(); !slices.Equal(got, want) {
		t.Fatalf("history %v, want %v", got, want)
	}
	if got := (&session{typed: []string{"a"}}).recallHistory(); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("no audit logger: %v", got)
	}
}

func TestShortWindows(t *testing.T) {
	for _, tc := range []struct{ p, want string }{
		{`C:\workspace\smart_ai_terminal\parry`, `C:\workspace\smart_ai_terminal\parry`},
		{`C:\a\workspace\smart_ai_terminal\parry`, `C:\...\smart_ai_terminal\parry`},
		{`~\a\b\c\d`, `~\...\c\d`},
		{`C:\`, `C:\`},
	} {
		if got := shortWindows(tc.p); got != tc.want {
			t.Errorf("shortWindows(%q) = %q, want %q", tc.p, got, tc.want)
		}
	}
}
