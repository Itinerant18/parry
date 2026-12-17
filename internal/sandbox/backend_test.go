package sandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAgentIsolation(t *testing.T) {
	p := Policy{ReadOnly: true, IsolateNetwork: true}
	linux := BubblewrapBackend{}.WrapCommand("/bin/sh", "pwd", "/", p)
	for _, arg := range []string{"--unshare-net", "--ro-bind", "--unshare-pid", "--die-with-parent", "--new-session"} {
		if !slices.Contains(linux.Args, arg) {
			t.Errorf("missing %s", arg)
		}
	}
	mac := SandboxExecBackend{}.WrapCommand("/bin/sh", "pwd", "/", p)
	if !strings.Contains(mac.Args[2], "(deny network*)") || !strings.Contains(mac.Args[2], "(deny file-write*)") {
		t.Fatal(mac.Args)
	}
}

func TestWrapCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix sandbox commands")
	}
	const command = "printf '%s' 'two words; $literal'"
	for _, tc := range []struct {
		name    string
		backend Backend
		prefix  []string
	}{
		{"seatbelt", SandboxExecBackend{}, []string{"/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny file-write*)"}},
		{"bubblewrap", BubblewrapBackend{Path: "/usr/bin/bwrap"}, []string{"/usr/bin/bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--die-with-parent", "--new-session", "--unshare-pid", "--"}},
		{"fallback", NoopFallbackBackend{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, ro := range []bool{true, false} {
				c := tc.backend.WrapCommand("/bin/sh", command, "/some dir", Policy{ReadOnly: ro})
				want := []string{"/bin/sh", "-c", command}
				if ro {
					want = append(tc.prefix, want...)
				}
				if c.Dir != "/some dir" || !slices.Equal(c.Args, want) {
					t.Fatalf("dir=%q args=%q", c.Dir, c.Args)
				}
			}
		})
	}
}

func TestProbeFailureDisablesAutoRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix sandbox commands")
	}
	dir := t.TempDir()
	// Presence on PATH is insufficient: the process must actually succeed.
	path := filepath.Join(dir, "bwrap")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 42\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	ctx := context.Background()
	s := probe(ctx, BubblewrapBackend{}, true)
	var status *exec.ExitError
	if !errors.As(s.ProbeErr, &status) || status.ExitCode() != 42 {
		t.Fatalf("probe did not spawn: %v", s.ProbeErr)
	}
	for _, result := range []Selection{s, probe(ctx, NoopFallbackBackend{}, true)} {
		if result.Available || result.AutoRead || result.Backend.Name() != "[AST-ONLY]" || result.ProbeErr == nil {
			t.Fatalf("unsafe fallback: %+v", result)
		}
	}
	if runtime.GOOS == "linux" {
		t.Setenv("PATH", t.TempDir())
		if result := Startup(ctx, true); result.Available || result.AutoRead || result.ProbeErr == nil {
			t.Fatalf("missing binary: %+v", result)
		}
	}
}

func TestCanceledProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix sandbox commands")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, b := range []Backend{BubblewrapBackend{Path: "/bin/true"}, SandboxExecBackend{}} {
		if result := probe(ctx, b, true); result.AutoRead || result.Available || !errors.Is(result.ProbeErr, context.Canceled) {
			t.Errorf("%s: %+v", b.Name(), result)
		}
	}
}

func TestKernelReadOnly(t *testing.T) {
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("bwrap"); err != nil {
			t.Skip("bubblewrap not installed")
		}
	case "darwin":
		if _, err := os.Stat(seatbelt); err != nil {
			t.Skip("sandbox-exec not installed")
		}
	default:
		t.Skip("no supported kernel backend")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s := Startup(ctx, true)
	if !s.Available || !s.AutoRead || s.ProbeErr != nil {
		t.Fatalf("kernel probe failed: %v", s.ProbeErr)
	}
	if Startup(ctx, false).AutoRead {
		t.Fatal("auto-read enabled without opt-in")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "input")
	if err := os.WriteFile(marker, []byte("readable"), 0o600); err != nil {
		t.Fatal(err)
	}
	ro := Policy{ReadOnly: true}
	read := s.Backend.WrapCommand("/bin/sh", "cat input", dir, ro)
	if out, err := read.CombinedOutput(); err != nil || string(out) != "readable" {
		t.Fatalf("sandbox read: %q %v", out, err)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for kernel-only write test")
	}
	// An isolated fixture tests the OS layer directly. The application AST
	// rejects this interpreter before it can reach a subprocess.
	const attempt = "python3 -B -c \"open('parry_ro_test','w').write('x')\""
	cmd := s.Backend.WrapCommand("/bin/sh", attempt, dir, ro)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, err := cmd.CombinedOutput()
	if err == nil || (!strings.Contains(string(output), "Errno 30") && !strings.Contains(string(output), "Errno 1]") && !strings.Contains(string(output), "Errno 13]")) {
		t.Fatalf("expected OS write denial, got %q, %v", output, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "parry_ro_test")); !os.IsNotExist(err) {
		t.Fatalf("write escaped: %v", err)
	}
	t.Logf("%s denied Python write: %s", s.Backend.Name(), strings.TrimSpace(string(output)))
}
func TestWindowsFallback(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	sel := Startup(context.Background(), true)
	if _, ok := sel.Backend.(NoopFallbackBackend); !ok || sel.AutoRead || sel.Available || sel.ProbeErr == nil {
		t.Fatalf("unsafe fallback %+v", sel)
	}
}
