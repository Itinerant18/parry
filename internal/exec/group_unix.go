//go:build unix

package exec

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
	"unsafe"
)

func prepareProcessGroup(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// foregroundTTY reports whether f is a terminal whose foreground process
// group is parry's own. ModeCharDevice alone also matches /dev/null.
func foregroundTTY(f *os.File) bool {
	pgrp, err := ttyPgrp(int(f.Fd()), syscall.TIOCGPGRP, 0)
	return err == nil && pgrp == syscall.Getpgrp()
}

// startForeground keeps Setpgid but hands the terminal to the child's new
// group, so reads from stdin work and Ctrl+C reaches the whole group. Ctrl+Z
// is ignored for the run: parry waits for exit only, and a stopped
// foreground group would otherwise strand the terminal. The returned func
// takes the terminal back; call it after the child has been reaped.
func startForeground(c *exec.Cmd, tty *os.File) func() {
	fd := int(tty.Fd())
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Foreground: true, Ctty: fd}
	signal.Ignore(syscall.SIGTSTP) // SIG_IGN is inherited across exec.
	return func() {
		// tcsetpgrp from a background group raises SIGTTOU unless ignored.
		signal.Ignore(syscall.SIGTTOU)
		_, _ = ttyPgrp(fd, syscall.TIOCSPGRP, syscall.Getpgrp())
		signal.Reset(syscall.SIGTTOU, syscall.SIGTSTP)
	}
}

func ttyPgrp(fd int, req uintptr, pgrp int) (int, error) {
	p := int32(pgrp)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(&p))); e != 0 {
		return 0, e
	}
	return int(p), nil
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
