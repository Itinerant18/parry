package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxCaptureBytes = 16 * 1024 // 16 KB ring cap for auto-diagnosis

// Result captures execution status, updated working directory, and bounded streams.
type Result struct {
	ExitCode int
	Stdout   string
	Stderr   string
	NewCWD   string
	TimedOut bool
	Canceled bool
}

var interactiveBinaries = map[string]bool{
	"vim": true, "nvim": true, "vi": true, "nano": true, "less": true,
	"more": true, "man": true, "htop": true, "top": true, "ssh": true,
	"tmux": true, "screen": true,
}

// SandboxAvailable reports whether a kernel-level read-only sandbox is present.
func SandboxAvailable() (string, bool) {
	if runtime.GOOS == "darwin" {
		if _, err := os.Stat("/usr/bin/sandbox-exec"); err == nil {
			return "macOS sandbox-exec", true
		}
	}
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("bwrap"); err == nil {
			return "Linux bubblewrap", true
		}
	}
	return "", false
}

// Run executes a shell command using Path B (TTY handoff) for interactive tools
// or Path A (captured subprocess with process-group SIGINT forwarding & optional OS sandbox).
func Run(ctx context.Context, command string, cwd string, readOnlySandbox bool, timeout time.Duration) Result {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return Result{ExitCode: 0, NewCWD: cwd}
	}

	// Fast-path bare `cd <dir>` directly in-process.
	if newDir, handled, err := tryBuiltinCD(trimmed, cwd); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return Result{ExitCode: 1, Stderr: err.Error(), NewCWD: cwd}
		}
		return Result{ExitCode: 0, NewCWD: newDir}
	}

	if isInteractive(trimmed) {
		return runInteractiveTTY(trimmed, cwd)
	}

	return runCaptured(ctx, trimmed, cwd, readOnlySandbox, timeout)
}

func tryBuiltinCD(cmd string, cwd string) (string, bool, error) {
	if strings.ContainsAny(cmd, ";&|<>`$") {
		return cwd, false, nil
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 || fields[0] != "cd" {
		return cwd, false, nil
	}
	var target string
	if len(fields) == 1 || fields[1] == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return cwd, true, err
		}
		target = home
	} else {
		target = fields[1]
		if strings.HasPrefix(target, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				target = filepath.Join(home, target[2:])
			}
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(cwd, target)
		}
	}
	info, err := os.Stat(target)
	if err != nil {
		return cwd, true, fmt.Errorf("cd: %w", err)
	}
	if !info.IsDir() {
		return cwd, true, fmt.Errorf("cd: not a directory: %s", target)
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return target, true, nil
	}
	return abs, true, nil
}

func isInteractive(cmd string) bool {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return false
	}
	base := filepath.Base(fields[0])
	if interactiveBinaries[base] {
		return true
	}
	if (base == "docker" || base == "kubectl") && strings.Contains(cmd, " -it ") {
		return true
	}
	return false
}

func runInteractiveTTY(command string, cwd string) Result {
	shell := userShell()
	c := exec.Command(shell, "-c", command)
	c.Dir = cwd
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr

	// Ignore SIGINT in parent while interactive child owns the TTY.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT)
	defer signal.Stop(sigCh)

	err := c.Run()
	return Result{ExitCode: exitCodeFromErr(err), NewCWD: cwd}
}

func runCaptured(parentCtx context.Context, command string, cwd string, readOnlySandbox bool, timeout time.Duration) Result {
	ctx := parentCtx
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(parentCtx, timeout)
		defer cancel()
	}

	// Track cwd changes in compound commands (e.g., `cd sub && ls`) when not in OS read-only sandbox.
	cwdFile := ""
	wrappedCmd := command
	if !readOnlySandbox {
		if tmp, err := os.CreateTemp("", "parry_cwd_*"); err == nil {
			cwdFile = tmp.Name()
			_ = tmp.Close()
			defer os.Remove(cwdFile)
			wrappedCmd = fmt.Sprintf("{ %s; }; __parry_rc=$?; pwd > %q; exit $__parry_rc", command, cwdFile)
		}
	}

	c := buildCommand(wrappedCmd, readOnlySandbox)
	c.Dir = cwd
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutBuf := &boundedBuffer{max: maxCaptureBytes}
	stderrBuf := &boundedBuffer{max: maxCaptureBytes}
	c.Stdout = io.MultiWriter(os.Stdout, stdoutBuf)
	c.Stderr = io.MultiWriter(os.Stderr, stderrBuf)

	if err := c.Start(); err != nil {
		return Result{ExitCode: 127, Stderr: err.Error(), NewCWD: cwd}
	}

	pgid := c.Process.Pid
	done := make(chan error, 1)
	go func() {
		done <- c.Wait()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT)
	defer signal.Stop(sigCh)

	var runErr error
	timedOut := false
	canceled := false

	select {
	case runErr = <-done:
	case <-sigCh:
		canceled = true
		terminateProcessGroup(pgid)
		runErr = <-done
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			timedOut = true
		} else {
			canceled = true
		}
		terminateProcessGroup(pgid)
		runErr = <-done
	}

	newCWD := cwd
	if cwdFile != "" {
		if data, err := os.ReadFile(cwdFile); err == nil {
			if p := strings.TrimSpace(string(data)); p != "" {
				newCWD = p
			}
		}
	}

	code := exitCodeFromErr(runErr)
	if timedOut {
		code = 124
	} else if canceled && code == 0 {
		code = 130
	}

	return Result{
		ExitCode: code,
		Stdout:   stdoutBuf.String(),
		Stderr:   stderrBuf.String(),
		NewCWD:   newCWD,
		TimedOut: timedOut,
		Canceled: canceled,
	}
}

func buildCommand(shellCmd string, readOnlySandbox bool) *exec.Cmd {
	shell := userShell()
	if readOnlySandbox {
		if runtime.GOOS == "darwin" {
			if _, err := os.Stat("/usr/bin/sandbox-exec"); err == nil {
				profile := "(version 1)(allow default)(deny file-write*)"
				return exec.Command("/usr/bin/sandbox-exec", "-p", profile, shell, "-c", shellCmd)
			}
		}
		if runtime.GOOS == "linux" {
			if bwrap, err := exec.LookPath("bwrap"); err == nil {
				return exec.Command(bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", shell, "-c", shellCmd)
			}
		}
	}
	return exec.Command(shell, "-c", shellCmd)
}

func terminateProcessGroup(pgid int) {
	_ = syscall.Kill(-pgid, syscall.SIGINT)
	time.AfterFunc(2*time.Second, func() {
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
	})
	time.AfterFunc(4*time.Second, func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	})
}

func userShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return 1
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if b.buf.Len()+n > b.max {
		excess := b.buf.Len() + n - b.max
		if excess >= b.buf.Len() {
			b.buf.Reset()
			if n > b.max {
				p = p[n-b.max:]
			}
		} else {
			b.buf.Next(excess)
		}
	}
	_, _ = b.buf.Write(p)
	return n, nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
