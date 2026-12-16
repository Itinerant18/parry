//go:build unix

package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/safety"
	"mvdan.cc/sh/v3/syntax"
)

func TestApprovalAdversarial(t *testing.T) {
	for _, tc := range []struct {
		what, cmd string
		want      error
	}{
		{"same", "cat *.txt", nil}, {"command", "cat a.txt", ErrApprovalBinding},
		{"cwd", "pwd", ErrApprovalBinding}, {"policy", "pwd", ErrVerdictChanged},
		{"env", "pwd", ErrApprovalBinding}, {"expiry", "pwd", ErrApprovalExpired},
		{"operand", "cp a.txt b.txt", ErrApprovalBinding}, {"redirect", "echo hi > b.txt", ErrApprovalBinding},
		{"symlink", "cat link", ErrApprovalBinding}, {"same-referent", "cat link", ErrApprovalBinding},
		{"add", "cat *.txt", ErrApprovalBinding}, {"remove", "cat ?.txt", ErrApprovalBinding},
		{"replace", "cat *.txt", ErrApprovalBinding}, {"zero", "cat *.log", ErrApprovalBinding},
		{"executable", "./tool", ErrApprovalBinding}, {"literal", "cat '*.log'", nil},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dir := t.TempDir()
			path := func(p string) string { return filepath.Join(dir, p) }
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, n := range []string{"a.txt", "b.txt", "tool", "replacement"} {
				must(os.WriteFile(path(n), []byte("fixture"), 0700))
			}
			must(os.Symlink("a.txt", path("link")))
			g := Gate{Guarded: true, CWD: dir, Logger: &audit.Logger{Path: filepath.Join(t.TempDir(), "log")}}
			now := time.Now()
			cmd := tc.cmd
			v := safety.Analyze(cmd, false)
			a := g.Bind("ai", cmd, false, v, now)
			if !a.snapshot.matches(dir) {
				t.Fatal("invalid initial snapshot")
			}
			switch tc.what {
			case "command":
				cmd = "cat b.txt"
			case "cwd":
				g.CWD = t.TempDir()
			case "policy":
				g.Policy.ProtectedPaths = []string{"/unrelated"}
			case "env":
				t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			case "expiry":
				now = now.Add(ApprovalTTL)
			case "operand", "redirect", "replace":
				must(os.Rename(path("replacement"), path("b.txt")))
			case "symlink", "same-referent":
				target := "b.txt"
				if tc.what == "same-referent" {
					target = "a.txt"
				}
				must(os.Symlink(target, path("swap")))
				must(os.Rename(path("swap"), path("link")))
			case "add":
				must(os.Rename(path("replacement"), path("c.txt")))
			case "zero", "literal":
				must(os.Rename(path("replacement"), path("new.log")))
			case "remove":
				must(os.Remove(path("a.txt")))
			case "executable":
				must(os.Rename(path("replacement"), path("tool")))
			}
			if _, err := g.Consume(a, cmd, now); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if _, err := g.Consume(a, tc.cmd, now); !errors.Is(err, ErrApprovalUsed) {
				t.Fatalf("replay: %v", err)
			}
		})
	}
}

func TestConcurrentConsume(t *testing.T) {
	g := Gate{CWD: t.TempDir(), Guarded: true, Logger: &audit.Logger{Path: filepath.Join(t.TempDir(), "log")}}
	now := time.Now()
	a := g.Bind("shell", "pwd", false, safety.Analyze("pwd", false), now)
	var wg sync.WaitGroup
	var ok atomic.Int32
	for range 32 {
		wg.Go(func() {
			if _, err := g.Consume(a, "pwd", now); err == nil {
				ok.Add(1)
			} else if !errors.Is(err, ErrApprovalUsed) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d successful consumers", ok.Load())
	}
}

// Try to launder arbitrary text with a forged read verdict. No execution,
// target resolution or log writes for fuzzer-controlled pathnames.
func FuzzApprovalBinder(f *testing.F) {
	for _, cmd := range []string{"ls", "pwd", "echo '", "unknown-guard-fixture", "$cmd", "pwd\x00", "cat a; touch b"} {
		f.Add(cmd, false)
		f.Add(cmd, true)
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, cmd string, mutate bool) {
		if len(cmd) > 4096 {
			return
		}
		g := Gate{CWD: dir, HasSandbox: true, ReadOnly: true}
		now := time.Now()
		a := g.Bind("shell", cmd, true, safety.Analyze("pwd", true), now)
		next := cmd
		if mutate {
			next += " "
		}
		_, err := g.Consume(a, next, now)
		v := safety.Analyze(cmd, true)
		_, parseErr := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
		if err == nil && (mutate || parseErr != nil || v.RiskTier != safety.RiskReadOnly || v.ApprovalPolicy != safety.PolicyAutoAllow) {
			t.Fatalf("forged read accepted for %q", cmd)
		}
		if _, again := g.Consume(a, cmd, now); !errors.Is(again, ErrApprovalUsed) {
			t.Fatalf("replay: %v", again)
		}
	})
}
