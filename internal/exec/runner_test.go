//go:build unix

package exec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Itinerant18/parry/internal/safety"
)

func TestCDPersistence(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	t.Setenv("SHELL", "/bin/sh")
	t.Setenv("TMPDIR", root)
	for _, name := range []string{"sub", "two words", "space "} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd, from, want string
		code            int
	}{
		{"cd", "sub", "", 0},
		{"cd ~", "sub", "", 0},
		{"cd ~/sub", "", "sub", 0},
		{"cd ..", "sub", "", 0},
		{"cd sub", "", "sub", 0},
		{"cd 'two words'", "", "two words", 0},
		{"cd 'space '", "", "space ", 0},
		{"cd missing", "sub", "sub", 1},
		{"cd file", "", "", 1},
		{"cd two words", "", "", 1},
		{"c'd' sub && pwd", "", "sub", 0},
		{"cd sub && pwd", "", "sub", 0},
		{"cd sub && false", "", "sub", 1},
		{"cd sub; pwd # comment", "", "sub", 0},
		{"cd sub\npwd", "", "sub", 0},
		{"(cd sub); pwd", "", "", 0},
		{"cd sub && exit 7", "", "sub", 7},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			start, want := filepath.Join(root, tc.from), filepath.Join(root, tc.want)
			got := Run(context.Background(), tc.cmd, start, false, 3*time.Second)
			if got.ExitCode != tc.code || got.NewCWD != want {
				t.Fatalf("result %+v, want %s status %d", got, want, tc.code)
			}
			if strings.Contains(tc.cmd, "pwd") && got.Stdout != want+"\n" {
				t.Errorf("stdout: %q", got.Stdout)
			}
			next := Run(context.Background(), "pwd", got.NewCWD, false, 3*time.Second)
			if next.ExitCode != 0 || next.Stdout != want+"\n" {
				t.Fatalf("subsequent pwd: %+v", next)
			}
		})
	}
	if after, err := os.Getwd(); err != nil || after != parent {
		t.Fatal("wrapper changed process cwd")
	}
	if files, err := filepath.Glob(filepath.Join(root, "parry_cwd_*")); err != nil || len(files) > 0 {
		t.Fatalf("cwd file leak: %v", files)
	}
}

func TestBoundedBuffer(t *testing.T) {
	const size = 16 * 1024
	b := &boundedBuffer{max: size}
	var full bytes.Buffer
	for _, n := range []int{0, 1, 4096, size - 2, 7, size, size*100 + 17, 735, 10000} {
		p := bytes.Repeat([]byte{byte(n)}, n)
		full.Write(p)
		if written, err := b.Write(p); err != nil || written != n {
			t.Fatalf("write: %d %v", written, err)
		}
		want := full.Bytes()[max(0, full.Len()-size):]
		if b.String() != string(want) || cap(b.data) > size {
			t.Fatalf("incorrect tail or capacity after %d bytes", n)
		}
	}
}

func TestConcurrentBuffer(t *testing.T) {
	b := &boundedBuffer{max: maxCaptureBytes}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if _, err := b.Write(bytes.Repeat([]byte("x"), 128)); err != nil {
					t.Error(err)
				}
				if len(b.String()) > maxCaptureBytes {
					t.Error("oversized snapshot")
				}
			}
		}()
	}
	wg.Wait()
	if len(b.String()) != maxCaptureBytes {
		t.Fatal("missing tail")
	}
}

type byteCount int

func (n *byteCount) Write(p []byte) (int, error) { *n += byteCount(len(p)); return len(p), nil }

func TestLargeStreams(t *testing.T) {
	const script = "head -c 2097152 /dev/zero; printf OUT; head -c 3145728 /dev/zero >&2; printf ERR >&2"
	c := exec.Command("/bin/sh", "-c", script)
	var out, errOut byteCount
	res := runCaptured(context.Background(), c, &out, &errOut)
	if res.ExitCode != 0 || out != 2097155 || errOut != 3145731 {
		t.Fatalf("status %d; streamed %d %d", res.ExitCode, out, errOut)
	}
	if res.Stdout != strings.Repeat("\x00", 16381)+"OUT" || res.Stderr != strings.Repeat("\x00", 16381)+"ERR" {
		t.Fatal("wrong stream tails")
	}
}

func TestInteractiveDetection(t *testing.T) {
	for _, s := range []string{"vim", "nvim foo", "/bin/vi", "nano", "less", "man ls", "htop", "top", "ssh host", "tmux", "docker exec -it c sh", "kubectl exec -ti p -- sh", "docker exec -i -t c sh", "kubectl exec --stdin --tty p"} {
		if !IsInteractive(s) {
			t.Errorf("missing TTY: %s", s)
		}
	}
	for _, s := range []string{"", "echo vim", "docker ps", "docker exec -i c cat", "kubectl exec pod -- echo -it", "docker logs --timestamps c"} {
		if IsInteractive(s) {
			t.Errorf("unexpected TTY: %s", s)
		}
	}
}

func TestReadOnlyRun(t *testing.T) {
	t.Setenv("SHELL", "/bin/sh")
	dir := t.TempDir()
	for _, cmd := range []string{"echo hi > out", "python3 -c \"open('out','w').write('x')\"", "vim out"} {
		res := Run(context.Background(), cmd, dir, true, time.Second)
		if res.ExitCode != 126 {
			t.Fatalf("expected AST denial for %q, got %+v", cmd, res)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); !os.IsNotExist(err) {
		t.Fatal("write escaped")
	}
	if res := Run(context.Background(), "echo ok", dir, true, 3*time.Second); res.ExitCode != 0 || res.Stdout != "ok\n" {
		t.Fatalf("read: %+v", res)
	}
}

func TestRunnerUsesReadOnlyMount(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux mount information")
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bubblewrap not installed")
	}
	if name, ok := SandboxAvailable(); !ok {
		t.Fatalf("real-spawn probe failed: %s", name)
	}
	t.Setenv("SHELL", "/bin/sh")
	// Read mount flags from the shell launched by Run, independently of
	// the backend's own write test. Never dump the complete mount table.
	const check = "awk '$2 == \"/\" {print substr($4,1,2)}' /proc/self/mounts"
	res := Run(context.Background(), check, t.TempDir(), true, 3*time.Second)
	if res.ExitCode != 0 || res.Stdout != "ro\n" {
		t.Fatalf("expected a read-only root: %+v", res)
	}
}

func TestLaunchFailurePreservesDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SHELL", filepath.Join(dir, "missing-shell"))
	for _, cmd := range []string{"pwd", "vim"} {
		res := Run(context.Background(), cmd, dir, false, 0)
		if res.ExitCode != 127 || res.Stderr == "" || res.NewCWD != dir {
			t.Fatalf("launch %q: %+v", cmd, res)
		}
	}
}

func TestCanceledBeforeLaunch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	got := Run(ctx, "touch out", dir, false, 0)
	if !got.Canceled || got.ExitCode != 130 || got.TimedOut {
		t.Fatalf("cancellation: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); !os.IsNotExist(err) {
		t.Fatal("command ran")
	}
}

func TestTimeout(t *testing.T) {
	t.Setenv("SHELL", "/bin/sh")
	res := Run(context.Background(), "sleep 30 | cat", t.TempDir(), false, 150*time.Millisecond)
	if res.ExitCode != 124 || !res.TimedOut || res.Canceled {
		t.Fatalf("timeout: %+v", res)
	}
}

func waitPID(t *testing.T, path string) int {
	t.Helper()
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		data, err := os.ReadFile(path)
		if err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 1 {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("missing child pid: %s", path)
	return 0
}

func TestInterruptWholePipeline(t *testing.T) {
	// Each stage records its PID before replacing itself with the real tool.
	dir := t.TempDir()
	c := exec.Command("/bin/sh", "-c", "echo $$ > leader; sh -c 'echo $$ > left; exec sleep 30' | sh -c 'echo $$ > right; exec cat'")
	c.Dir = dir
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan Result, 1)
	go func() { done <- runCaptured(ctx, c, io.Discard, io.Discard) }()
	leader := waitPID(t, filepath.Join(dir, "leader"))
	pids := []int{leader, waitPID(t, filepath.Join(dir, "left")), waitPID(t, filepath.Join(dir, "right"))}
	for _, pid := range pids {
		if group, err := syscall.Getpgid(pid); err != nil || group != leader || group == syscall.Getpgrp() {
			t.Fatalf("pid %d: group=%d leader=%d err=%v", pid, group, leader, err)
		}
	}
	// The wrapper receives Ctrl+C, not the private child group.
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-done:
		if result.ExitCode != 130 || !result.Canceled || result.TimedOut {
			t.Fatalf("interrupt: %+v", result)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("interrupt did not return")
	}
	for _, pid := range pids {
		if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
			t.Errorf("surviving process %d: %v", pid, err)
		}
	}
	t.Logf("reaped pipeline leader and stages %v", pids)
}

func TestEscalationAfterLeaderExit(t *testing.T) {
	dir := t.TempDir()
	c := exec.Command("/bin/sh", "-c", "sh -c 'trap \"\" INT TERM; echo $$ > stubborn; exec sleep 30' >/dev/null 2>&1 & wait")
	c.Dir = dir
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Result, 1)
	go func() { done <- runCaptured(ctx, c, io.Discard, io.Discard) }()
	pid := waitPID(t, filepath.Join(dir, "stubborn"))
	start := time.Now()
	cancel()
	select {
	case result := <-done:
		if !result.Canceled || result.ExitCode != 130 || time.Since(start) < 4*time.Second {
			t.Fatalf("early or incorrect termination: %+v", result)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("group not killed")
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("surviving descendant %d: %v", pid, err)
	}
}

func TestWantsTTY(t *testing.T) {
	for _, s := range []string{
		"python3", "python3 -q", "python -i", "ipython", "node", "node -i", "deno", "deno repl", "bun repl",
		"irb", "lua", "ghci", "iex", "julia", "jshell", "R", "bc -l", "php -a", "bash", "zsh -l", "sh", "pwsh",
		"emacs f", "psql -h db", "mysql -u root", "sqlite3 x.db", "redis-cli", "gdb ./a.out", "fzf", "lazygit",
		"claude", "aider", "sudo apt update", "su -", "passwd", "crontab -e", "npm init", "gh auth login",
		"aws configure", "terraform apply", "ollama run llama3", "podman run -it alpine sh",
		"git rebase -i HEAD~3", "git add -p", "git add --patch", "git commit", "git commit --amend",
		"vim x", "docker exec -it c sh",
	} {
		if !WantsTTY(s) {
			t.Errorf("missing TTY: %q", s)
		}
	}
	for _, s := range []string{
		"", "python3 x.py", "python3 -c 'print(1)'", "python3 -m http.server", "python3 --version",
		"node app.js", "node -e 1", "node -v", "sh -c 'echo hi'", "bash script.sh", "pwsh -Command ls",
		"cat f | python3", "python3 < in.py", "echo 1 | bc", "php x.php", "ruby x.rb",
		"git commit -m msg", "git commit -am msg", "git commit -F f", "git commit --message=x", "git commit --no-edit --amend",
		"git add .", "git rebase main", "git status", "npm init -y", "terraform apply -auto-approve", "terraform plan",
		"ollama run llama3 'hi'", "ollama list", "crontab -l", "gh pr list", "aws s3 ls", "echo python3",
		"podman ps", "deno run x.ts",
	} {
		if WantsTTY(s) {
			t.Errorf("unexpected TTY: %q", s)
		}
	}
	// The exported predicate drives parryd and --json refusals: keep it narrow.
	for _, s := range []string{"python3", "sudo ls", "git commit", "sh"} {
		if IsInteractive(s) {
			t.Errorf("IsInteractive widened: %q", s)
		}
	}
}

func TestNonTerminalStdinStaysClosed(t *testing.T) {
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devnull.Close() }()
	if foregroundTTY(devnull) {
		t.Fatal("/dev/null treated as a foreground terminal")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()
	if foregroundTTY(r) {
		t.Fatal("pipe treated as a foreground terminal")
	}
	// Captured runs without a terminal keep EOF stdin, so a prompt returns
	// at once instead of hanging the test (or --json/parryd callers).
	t.Setenv("SHELL", "/bin/sh")
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := RunTo(ctx, `read x; echo "got:$x"`, t.TempDir(), false, 0, &out, io.Discard)
	if res.TimedOut || !strings.Contains(out.String(), "got:") {
		t.Fatalf("read did not see EOF: %+v %q", res, out.String())
	}
}

func TestWantsTTYOneShotClients(t *testing.T) {
	for _, s := range []string{"psql mydb", "psql -h db -U me", "sqlite3 x.db", "redis-cli -h host", "gdb -p 123", "su -c ls", "sudo -e /etc/hosts", "claude", "gemini", "opencode"} {
		if !WantsTTY(s) {
			t.Errorf("missing TTY: %q", s)
		}
	}
	// One-shot queries keep capture and the AI timeout.
	for _, s := range []string{"psql -c 'select 1'", "psql --command=x", "mysql -e x", "sqlite3 x.db 'select 1'", "duckdb x.db q", "redis-cli ping", "redis-cli -h host ping", "claude -p hi", "codex exec fix", "aider --message x", "mongosh --eval 1"} {
		if WantsTTY(s) {
			t.Errorf("unexpected TTY: %q", s)
		}
	}
}

func TestDirectorySession(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	t.Setenv("OLDPWD", "")
	t.Setenv("SHELL", "/bin/sh") // no native pushd or dirs
	sub := filepath.Join(root, "two words")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	var d DirectoryState
	cwd := root
	for _, tc := range []struct {
		cmd      string
		ro       bool
		code     int
		dir, out string
	}{
		{"cd -", false, 1, root, ""},
		{"popd", false, 1, root, ""},
		{"pushd 'two words'", false, 0, sub, "~/two words ~\n"},
		{"pushd missing", false, 1, sub, ""},
		{"dirs -lp", true, 0, sub, sub + "\n" + root + "\n"},
		{"pushd ..", true, 126, sub, ""},
		{"dirs > blocked", true, 126, sub, ""},
		{"cd -", false, 0, root, root + "\n"},
		{"cd missing", false, 1, root, ""},
		{"cd -", false, 0, sub, sub + "\n"},
		{"echo \"$OLDPWD\"", false, 0, sub, root + "\n"},
		{"pushd ..", false, 0, root, "~ ~/two words ~\n"},
		{"pushd", false, 0, sub, "~/two words ~ ~\n"},
		{"popd", false, 0, root, "~ ~\n"},
		{"popd", false, 0, root, "~\n"},
		{"popd", false, 1, root, ""},
		{"cd two\\ words && false", false, 1, sub, ""},
		{"cd -", false, 0, root, root + "\n"},
		{"pushd two\\ words", false, 0, sub, "~/two words ~\n"},
		{"dirs -c", false, 0, sub, ""},
		{"dirs", true, 0, sub, "~/two words\n"},
	} {
		var out, stderr bytes.Buffer
		got := d.RunWithPolicy(context.Background(), tc.cmd, cwd, tc.ro, time.Second, &out, &stderr, safety.Policy{})
		if got.ExitCode != tc.code || got.NewCWD != tc.dir || got.Stdout != tc.out || out.String() != tc.out {
			t.Fatalf("%s: %+v stream %q stderr %q", tc.cmd, got, out.String(), stderr.String())
		}
		cwd = got.NewCWD
	}
	if os.Getenv("OLDPWD") != "" {
		t.Fatal("process environment changed")
	}
}

func TestFailedPopRetainsStack(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "old")
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	run := func(d *DirectoryState, cmd, cwd string) Result {
		return d.RunWithPolicy(context.Background(), cmd, cwd, false, time.Second, io.Discard, io.Discard, safety.Policy{})
	}
	var a, b DirectoryState
	if r := run(&a, "pushd ..", old); r.NewCWD != root || r.ExitCode != 0 {
		t.Fatal(r)
	}
	if r := run(&b, "popd", root); r.ExitCode != 1 {
		t.Fatal("shared session", r)
	}
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}
	if r := run(&a, "popd", root); r.ExitCode != 1 || r.NewCWD != root {
		t.Fatal(r)
	}
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	if r := run(&a, "popd", root); r.NewCWD != old || r.ExitCode != 0 {
		t.Fatal(r)
	}
}
