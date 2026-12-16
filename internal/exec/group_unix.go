//go:build unix

package exec

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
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
