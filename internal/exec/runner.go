package exec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/sandbox"
)

// Result captures execution status, updated working directory, and bounded streams.
type Result struct {
	ExitCode int
	Stdout   string
	Stderr   string
	NewCWD   string
	TimedOut bool
	Canceled bool
}

// The startup banner, mode switches and command launches share one probe.
// Automatic execution stays off in v0.1 even if the probe succeeds.
var sessionSandbox = sync.OnceValue(func() sandbox.Selection {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return sandbox.Startup(ctx, false)
})

func SandboxAvailable() (string, bool) {
	s := sessionSandbox()
	return s.Backend.Name(), s.Available
}

// Run streams child output to the terminal.
func Run(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration) Result {
	return RunTo(ctx, command, cwd, readOnly, timeout, os.Stdout, os.Stderr)
}

// RunTo is Run with explicit output writers; the 16 KiB capture rings fill
// either way. Interactive programs need the real terminal, so with any other
// writer they are refused instead of handed the TTY.
func RunTo(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration, stdout, stderr io.Writer) Result {
	return RunWithPolicy(ctx, command, cwd, readOnly, timeout, stdout, stderr, safety.Policy{})
}

// RunWithPolicy repeats the final hard-block check with the same trusted
// policy that was used for launch authorization. Never take policy from RPC.
func RunWithPolicy(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration, stdout, stderr io.Writer, rules safety.Policy) Result {
	return runWithPolicy(ctx, command, cwd, readOnly, timeout, stdout, stderr, rules, false)
}

// CaptureAgent always selects the probed kernel backend, including for help
// probes. No terminal, shell startup environment or cloud keys are inherited.
func CaptureAgent(ctx context.Context, command, cwd string, timeout time.Duration) Result {
	if !sessionSandbox().Available {
		return Result{ExitCode: 126, NewCWD: cwd, Stderr: "kernel sandbox unavailable"}
	}
	return runWithPolicy(ctx, command, cwd, true, timeout, io.Discard, io.Discard, safety.Policy{}, true)
}

func runWithPolicy(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration, stdout, stderr io.Writer, rules safety.Policy, agent bool) Result {
	if strings.TrimSpace(command) == "" {
		return Result{NewCWD: cwd}
	}
	if ctx.Err() != nil {
		return interrupted(cwd, ctx.Err())
	}
	// The REPL handles approval. Enforce absolute denials here too, including
	// for callers using the AST-only fallback or a direct TTY handoff.
	verdict := safety.AnalyzeWithPolicy(command, readOnly, rules)
	if verdict.ApprovalPolicy == safety.PolicyHardBlock {
		return failureTo(stderr, cwd, 126, errors.New("blocked by safety policy"))
	}
	if dir, handled, err := tryBuiltinCD(command, cwd); handled {
		if err != nil {
			return failureTo(stderr, cwd, 1, err)
		}
		return Result{NewCWD: dir}
	}

	var backend sandbox.Backend = sandbox.NoopFallbackBackend{}
	if readOnly {
		backend = sessionSandbox().Backend
	}
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	if agent {
		shell = "/bin/sh"
	}
	policy := sandbox.Policy{ReadOnly: readOnly, IsolateNetwork: agent}
	if IsInteractive(command) {
		if stdout != os.Stdout {
			return failureTo(stderr, cwd, 126, errors.New("interactive command needs a terminal"))
		}
		return runInteractiveTTY(backend.WrapCommand(shell, command, cwd, policy))
	}

	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var dirFile *os.File
	changesDir := slices.ContainsFunc(verdict.ParsedBinaries, func(bin string) bool {
		return bin == "cd" || bin == "pushd" || bin == "popd"
	})
	if !readOnly && changesDir {
		var err error
		dirFile, err = cwdCapture()
		if err != nil {
			return failureTo(stderr, cwd, 1, err)
		}
		// A fixed trap avoids shell interpolation of the temporary filename
		// or user input and preserves the status of the original command.
		command = "trap 'command pwd -P >&3' EXIT\n" + command
	}
	c := backend.WrapCommand(shell, command, cwd, policy)
	if agent {
		c.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	}
	if dirFile != nil {
		c.ExtraFiles = []*os.File{dirFile}
	}
	res := runCaptured(ctx, c, stdout, stderr)
	if dirFile != nil {
		if !res.Canceled && !res.TimedOut {
			res.NewCWD = capturedDir(dirFile, cwd)
		}
		if err := dirFile.Close(); err != nil {
			fmt.Fprintln(os.Stderr, "parry: closing cwd capture:", err)
		}
	}
	return res
}

func failure(cwd string, code int, err error) Result {
	return failureTo(os.Stderr, cwd, code, err)
}

func failureTo(w io.Writer, cwd string, code int, err error) Result {
	_, _ = fmt.Fprintln(w, err) // Result also carries the original error.
	return Result{ExitCode: code, Stderr: err.Error(), NewCWD: cwd}
}

func interrupted(cwd string, err error) Result {
	if errors.Is(err, context.DeadlineExceeded) {
		return Result{NewCWD: cwd, TimedOut: true, ExitCode: 124}
	}
	return Result{NewCWD: cwd, Canceled: true, ExitCode: 130}
}

// Only handle unambiguous literal paths here. Quoting, expansions, options
// and compound statements are left to the shell with cwd capture.
func tryBuiltinCD(cmd, cwd string) (string, bool, error) {
	if strings.ContainsAny(cmd, ";&|<>\x60$\\\"'\n*?[]{}()#") {
		return cwd, false, nil
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 || fields[0] != "cd" {
		return cwd, false, nil
	}
	if len(fields) > 2 && !strings.HasPrefix(fields[1], "-") {
		return cwd, true, errors.New("cd: too many arguments")
	}
	if len(fields) > 2 {
		return cwd, false, nil
	}
	target := "~"
	if len(fields) == 2 {
		target = fields[1]
	}
	if strings.HasPrefix(target, "-") {
		return cwd, false, nil
	}
	if target == "~" || strings.HasPrefix(target, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return cwd, true, err
		}
		target = filepath.Join(home, strings.TrimPrefix(target, "~"))
	} else if strings.HasPrefix(target, "~") {
		return cwd, false, nil
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(cwd, target)
	}
	dir, err := filepath.Abs(target)
	if err != nil {
		return cwd, true, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return cwd, true, fmt.Errorf("cd: %w", err)
	}
	if !info.IsDir() {
		return cwd, true, fmt.Errorf("cd: not a directory: %s", target)
	}
	return dir, true, nil
}

// Unlink immediately so cleanup does not depend on the shell's exit path.
func cwdCapture() (*os.File, error) {
	f, err := os.CreateTemp("", "parry_cwd_*")
	if err != nil {
		return nil, err
	}
	if err = os.Remove(f.Name()); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func capturedDir(f *os.File, fallback string) string {
	// fd 3 is accessible to the child. Never trust arbitrary contents or size.
	var buf [4097]byte
	n, err := f.ReadAt(buf[:], 0)
	if err != io.EOF || n == 0 || buf[n-1] != '\n' {
		return fallback
	}
	dir := string(buf[:n-1])
	if !filepath.IsAbs(dir) {
		return fallback
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return fallback
	}
	return dir
}

var interactiveBinaries = map[string]bool{
	"vim": true, "nvim": true, "vi": true, "nano": true, "less": true,
	"more": true, "man": true, "htop": true, "top": true, "ssh": true,
	"tmux": true, "screen": true,
}

// IsInteractive reports whether cmd needs direct TTY control (Path B).
func IsInteractive(cmd string) bool {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return false
	}
	base := filepath.Base(fields[0])
	if interactiveBinaries[base] {
		return true
	}
	if base != "docker" && base != "kubectl" {
		return false
	}
	var interactive, tty bool
	for _, arg := range fields[1:] {
		switch {
		case arg == "--":
			return interactive && tty
		case arg == "--interactive" || arg == "--stdin":
			interactive = true
		case arg == "--tty":
			tty = true
		case strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--"):
			interactive = interactive || strings.Contains(arg, "i")
			tty = tty || strings.Contains(arg, "t")
		}
	}
	return interactive && tty
}

func runInteractiveTTY(c *exec.Cmd) Result {
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Keep the child in the terminal foreground group and let it handle
	// Ctrl+C natively. Notify avoids inheriting SIG_IGN across exec.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	err := c.Run()
	if err != nil && c.ProcessState == nil {
		return failure(c.Dir, 127, err)
	}
	code := exitCodeFromErr(err)
	return Result{ExitCode: code, NewCWD: c.Dir, Canceled: code == 130}
}

func runCaptured(ctx context.Context, c *exec.Cmd, stdout, stderr io.Writer) Result {
	if ctx.Err() != nil {
		return interrupted(c.Dir, ctx.Err())
	}
	out, errOut := &boundedBuffer{max: maxCaptureBytes}, &boundedBuffer{max: maxCaptureBytes}
	c.Stdout = io.MultiWriter(stdout, out)
	c.Stderr = io.MultiWriter(stderr, errOut)
	prepareProcessGroup(c)
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	if err := c.Start(); err != nil {
		return failureTo(stderr, c.Dir, 127, err)
	}
	done := make(chan int, 1)
	go func() { done <- exitCodeFromErr(c.Wait()) }()
	res := Result{NewCWD: c.Dir}
	select {
	case code := <-done:
		res.ExitCode = code
		res.Canceled = code == 130
	case <-interrupts:
		res = interrupted(c.Dir, context.Canceled)
		terminateProcessGroup(c.Process.Pid)
		<-done // Always reap. The interrupt determines the reported status.
	case <-ctx.Done():
		res = interrupted(c.Dir, ctx.Err())
		terminateProcessGroup(c.Process.Pid)
		<-done
	}
	res.Stdout, res.Stderr = out.String(), errOut.String()
	return res
}
