//go:build darwin

package tui

import (
	"os"
	"syscall"
	"unsafe"
)

// drainInput discards keys typed before a prompt was drawn (TIOCFLUSH with
// FREAD), so no keystroke meant for something else answers it.
func drainInput() {
	which := 1 // FREAD
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), syscall.TIOCFLUSH, uintptr(unsafe.Pointer(&which)))
}
