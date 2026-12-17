package tui

import (
	"os"

	"golang.org/x/sys/windows"
)

// Stat on console handles cannot reliably distinguish a console from NUL.
func isTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

// Typeahead from the previous command must never answer an approval or
// credential prompt. The idle editor deliberately keeps typeahead.
func drainInput() {
	_ = windows.FlushConsoleInputBuffer(windows.Handle(os.Stdin.Fd()))
}
