//go:build linux && (amd64 || arm64)

package tui

import (
	"os"
	"syscall"
)

// tcflsh is TCFLSH from the generic Linux ioctl table (asm-generic/ioctls.h),
// shared by amd64 and arm64; the syscall package does not export it on every
// architecture. tciflush (0) flushes data received but not read.
const (
	tcflsh   = 0x540B
	tciflush = 0
)

// drainInput discards keys typed before a prompt was drawn, so no keystroke
// meant for something else answers it.
func drainInput() {
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), tcflsh, tciflush)
}
