//go:build unix

package exec

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"mvdan.cc/sh/v3/syntax"
)

func prepareProcessGroup(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// prepareSession is prepareProcessGroup for a child reading the terminal.
// Setsid also makes the child its own group leader (pgid == pid), so the
// -pgid teardown is unchanged; Setpgid cannot be combined with it. With no
// controlling terminal, reads from the inherited TTY on fd 0 never stop the
// child with SIGTTIN, and parry stays the foreground group that receives
// Ctrl+C and escalates. TIOCSTI needs a controlling terminal, so the child
// cannot inject keystrokes into parry. Trade-off: open("/dev/tty") fails, so
// programs that insist on it (sudo, ssh passphrases) belong on Path B.
func prepareSession(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// foregroundTTY reports whether f is a terminal whose foreground process
// group is parry's own. ModeCharDevice alone also matches /dev/null.
func foregroundTTY(f *os.File) bool {
	var pgrp int32
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGPGRP, uintptr(unsafe.Pointer(&pgrp)))
	return e == 0 && int(pgrp) == syscall.Getpgrp()
}

// Wait for the whole group, even when its leader exits before a descendant
// which closed its output streams. Never leave asynchronous kill callbacks.
func terminateProcessGroup(pgid int) {
	if pgid <= 0 {
		return
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGKILL} {
		if err := syscall.Kill(-pgid, sig); errors.Is(err, syscall.ESRCH) {
			return
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exitErr.ExitCode()
	}
	return 1
}

// Only intercept a standalone builtin with literal arguments. In particular
// never discard a redirect, assignment, substitution or second statement.
func directoryArgs(command string) ([]string, bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil || len(f.Stmts) != 1 {
		return nil, false
	}
	st := f.Stmts[0]
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(call.Assigns) != 0 || len(st.Redirs) != 0 || st.Background || st.Negated || st.Coprocess {
		return nil, false
	}
	args := []string{call.Args[0].Lit()}
	switch args[0] {
	case "cd", "pushd", "popd", "dirs":
	default:
		return nil, false
	}
	if args[0] == "cd" && len(call.Args) > 1 && strings.HasPrefix(call.Args[1].Lit(), "-") && call.Args[1].Lit() != "-" && call.Args[1].Lit() != "--" {
		return nil, false
	}
	for _, w := range call.Args[1:] {
		var b strings.Builder
		for _, part := range w.Parts {
			switch p := part.(type) {
			case *syntax.Lit:
				val := strings.ReplaceAll(p.Value, "\\ ", " ")
				if strings.ContainsAny(val, "\\*?[]{}") {
					return nil, false
				}
				if b.Len() == 0 && strings.HasPrefix(val, "~") {
					if val != "~" && !strings.HasPrefix(val, "~/") {
						return nil, false
					}
					if os.Getenv("HOME") == "" {
						return nil, false
					}
					val = os.Getenv("HOME") + val[1:]
				}
				b.WriteString(val)
			case *syntax.SglQuoted:
				if p.Dollar {
					return nil, false
				}
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				if p.Dollar {
					return nil, false
				}
				for _, inner := range p.Parts {
					lit, ok := inner.(*syntax.Lit)
					if !ok || strings.Contains(lit.Value, "\\") {
						return nil, false
					}
					b.WriteString(lit.Value)
				}
			default:
				return nil, false
			}
		}
		args = append(args, b.String())
	}
	return args, true
}

func failure(cwd string, code int, err error) Result {
	return failureTo(os.Stderr, cwd, code, err)
}

func runInteractiveTTY(_ context.Context, c *exec.Cmd) Result {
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

func directoryTarget(cwd, target string) string {
	if !filepath.IsAbs(target) {
		target = filepath.Join(cwd, target)
	}
	return target
}
func startGroup(c *exec.Cmd) (func(), func(), error) {
	if c.Stdin == os.Stdin {
		prepareSession(c)
	} else {
		prepareProcessGroup(c)
	}
	if err := c.Start(); err != nil {
		return nil, nil, err
	}
	return func() { terminateProcessGroup(c.Process.Pid) }, func() {}, nil
}
