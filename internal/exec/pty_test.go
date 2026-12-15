//go:build unix

package exec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newShell(t *testing.T) *PTYShell {
	t.Helper()
	p := NewPTYShell()
	t.Cleanup(p.Close)
	return p
}

func TestPTYStatePersists(t *testing.T) {
	p := newShell(t)
	dir := t.TempDir()
	ctx := context.Background()
	steps := []struct {
		cmd, want string
		code      int
	}{
		{"export PARRY_PTY_X=persisted", "", 0},
		{"alias hi='echo alias-ok'", "", 0},
		{"greet() { echo fn-$1; }", "", 0},
		{"echo $PARRY_PTY_X", "persisted", 0},
		{"hi", "alias-ok", 0},
		{"greet ok", "fn-ok", 0},
		{"false", "", 1},
		{"(exit 7)", "", 7},
	}
	for _, s := range steps {
		res := p.Run(ctx, s.cmd, dir, 5*time.Second)
		if res.ExitCode != s.code || !strings.Contains(res.Stdout, s.want) {
			t.Fatalf("%q: exit %d stdout %q", s.cmd, res.ExitCode, res.Stdout)
		}
		if strings.Contains(res.Stdout, "\x1b]7770") || strings.Contains(res.Stdout, "\r") {
			t.Fatalf("%q leaked marker or CR: %q", s.cmd, res.Stdout)
		}
	}
}

func TestPTYTracksDirectory(t *testing.T) {
	p := newShell(t)
	base := t.TempDir()
	sub := filepath.Join(base, "sub dir; $x")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	res := p.Run(context.Background(), "cd 'sub dir; $x'", base, 5*time.Second)
	if res.ExitCode != 0 || res.NewCWD != sub {
		t.Fatalf("cd: %+v", res)
	}
	// The caller's cwd wins: a Path A cd elsewhere is applied on next use.
	res = p.Run(context.Background(), "pwd", base, 5*time.Second)
	if strings.TrimSpace(res.Stdout) != base {
		t.Fatalf("cwd not synchronized: %q", res.Stdout)
	}
}

func TestPTYForgedMarkerIgnored(t *testing.T) {
	p := newShell(t)
	res := p.Run(context.Background(), `printf '\033]7770;forged;0;/\007'; echo after; exit_code() { return 3; }; exit_code`, t.TempDir(), 5*time.Second)
	if res.ExitCode != 3 || !strings.Contains(res.Stdout, "after") {
		t.Fatalf("forged marker ended the command early: %+v", res)
	}
}

func TestPTYStdinIsNull(t *testing.T) {
	p := newShell(t)
	start := time.Now()
	res := p.Run(context.Background(), "cat; read x; echo done-$?", t.TempDir(), 5*time.Second)
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "done-1") || time.Since(start) > 3*time.Second {
		t.Fatalf("stdin not /dev/null: %+v", res)
	}
}

func TestPTYTimeoutAndRecovery(t *testing.T) {
	p := newShell(t)
	dir := t.TempDir()
	p.Run(context.Background(), "export KEPT=yes", dir, 5*time.Second)
	start := time.Now()
	res := p.Run(context.Background(), "sleep 30", dir, 300*time.Millisecond)
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("SIGINT did not stop the job; took %s", time.Since(start))
	}
	if !res.TimedOut || res.ExitCode != 124 {
		t.Fatalf("timeout: %+v", res)
	}
	if res := p.Run(context.Background(), "echo alive-$KEPT", dir, 5*time.Second); res.ExitCode != 0 || !strings.Contains(res.Stdout, "alive-yes") {
		t.Fatalf("shell unusable after timeout: %+v", res)
	}
}

func TestPTYRestartsAfterExit(t *testing.T) {
	p := newShell(t)
	dir := t.TempDir()
	p.Run(context.Background(), "export GONE=1", dir, 5*time.Second)
	if res := p.Run(context.Background(), "exit 5", dir, 5*time.Second); res.ExitCode == 0 {
		t.Fatalf("exit not reported: %+v", res)
	}
	res := p.Run(context.Background(), "echo fresh-${GONE:-unset}", dir, 5*time.Second)
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "fresh-unset") {
		t.Fatalf("no fresh shell after exit: %+v", res)
	}
}

func TestPTYBoundedCapture(t *testing.T) {
	p := newShell(t)
	res := p.Run(context.Background(), "head -c 200000 /dev/zero | tr '\\0' x; echo; echo tail-ok", t.TempDir(), 10*time.Second)
	if res.ExitCode != 0 || len(res.Stdout) > maxCaptureBytes || !strings.Contains(res.Stdout, "tail-ok") {
		t.Fatalf("capture: exit %d len %d", res.ExitCode, len(res.Stdout))
	}
}

func TestPTYEscalatesWhenJobIgnoresSIGINT(t *testing.T) {
	p := newShell(t)
	dir := t.TempDir()
	p.Run(context.Background(), "export LOST=1", dir, 5*time.Second)
	res := p.Run(context.Background(), "trap '' INT; sleep 31.7", dir, 200*time.Millisecond)
	if !res.TimedOut || res.ExitCode != 124 {
		t.Fatalf("escalation: %+v", res)
	}
	time.Sleep(200 * time.Millisecond)
	if out, _ := exec.Command("pgrep", "-f", "sleep 31.7").Output(); len(out) > 0 {
		t.Fatalf("orphaned job survived teardown: %s", out)
	}
	if res := p.Run(context.Background(), "echo new-${LOST:-fresh}", dir, 5*time.Second); !strings.Contains(res.Stdout, "new-fresh") {
		t.Fatalf("no fresh shell after teardown: %+v", res)
	}
}
