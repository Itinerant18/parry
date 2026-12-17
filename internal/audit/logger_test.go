package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/safety"
)

func TestPrivateScrubbedAppend(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".parry")
	path := filepath.Join(dir, "audit.jsonl")
	value := strings.Repeat("xY3_", 10)
	input := "TOKEN=" + value
	entry := Entry{UserInput: input, Command: input, RollbackHint: input, Route: "rollback",
		Verdict: safety.SafetyVerdict{Reasons: []string{input}, ParsedBinaries: []string{input}}}
	for i := 0; i < 2; i++ {
		if i == 1 {
			// Existing permissive files must be repaired on the next session.
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		logger, err := NewDefaultLogger()
		if err != nil {
			t.Fatal(err)
		}
		entry.ExitCode = i
		if err := logger.Log(entry); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
			info, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" && info.Mode().Perm() != want {
				t.Fatalf("mode %o, want %o", info.Mode().Perm(), want)
			}
		}
	}
	if entry.Verdict.Reasons[0] != input || entry.Verdict.ParsedBinaries[0] != input {
		t.Fatal("logger mutated caller's verdict")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(value)) || bytes.Count(data, []byte("[REDACTED]")) != 10 {
		t.Fatal("missing or incomplete redaction")
	}
	lines := bytes.Split(data, []byte("\n"))
	if len(lines) != 3 || len(lines[2]) != 0 {
		t.Fatal("expected two complete JSONL records")
	}
	for i, line := range lines[:2] {
		var got Entry
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatal(err)
		}
		if got.Timestamp == "" || got.ExitCode != i || got.Route != "rollback" {
			t.Fatal("missing metadata or incorrect order")
		}
	}
}

func TestRejectLinkedAuditPaths(t *testing.T) {
	for _, kind := range []string{"directory", "file", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			if kind == "directory" {
				if err := os.Symlink(t.TempDir(), filepath.Join(home, ".parry")); err != nil {
					t.Fatal(err)
				}
				if _, err := NewDefaultLogger(); err == nil {
					t.Fatal("accepted directory symlink")
				}
				return
			}
			logger, err := NewDefaultLogger()
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(home, "other")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			link := os.Symlink
			if kind == "hardlink" {
				link = os.Link
			}
			if err := link(target, logger.Path); err != nil {
				t.Fatal(err)
			}
			if err := logger.Log(Entry{}); err == nil {
				t.Fatal("accepted linked log")
			}
			if info, err := os.Stat(target); err != nil || info.Size() != 0 {
				t.Fatal("link target changed")
			}
		})
	}
}

func TestRecentCommands(t *testing.T) {
	l := &Logger{Path: filepath.Join(t.TempDir(), "audit.jsonl")}
	if got := l.RecentCommands(10); got != nil {
		t.Fatalf("missing log: %v", got)
	}
	for _, e := range []Entry{
		{Route: "shell", Command: "git status", Approved: true},
		{Route: "ai", Command: "rm -rf build", Approved: false}, // denied never enters history
		{Route: "ai_discovery", Command: "docker ps", Approved: true},
		{Route: "shell", Command: "ls", Approved: true},
		{Route: "shell", Command: "git status", Approved: true}, // repeat moves to newest
		{Route: "ai_fix", Command: "export TOKEN=" + strings.Repeat("xY3_", 10), Approved: true},
	} {
		if err := l.Log(e); err != nil {
			t.Fatal(err)
		}
	}
	got := l.RecentCommands(10)
	if len(got) != 3 || got[0] != "ls" || got[1] != "git status" || strings.Contains(got[2], "xY3_") {
		t.Fatalf("history: %q", got)
	}
	if got := l.RecentCommands(1); len(got) != 1 || !strings.HasPrefix(got[0], "export TOKEN=") {
		t.Fatalf("limit: %q", got)
	}
	// A huge log is read only from its bounded tail.
	pad := bytes.Repeat([]byte("x"), historyTailBytes)
	f, err := os.OpenFile(l.Path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(pad, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Log(Entry{Route: "shell", Command: "pwd", Approved: true}); err != nil {
		t.Fatal(err)
	}
	if got := l.RecentCommands(10); len(got) != 1 || got[0] != "pwd" {
		t.Fatalf("tail read: %q", got)
	}
}
