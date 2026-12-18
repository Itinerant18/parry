//go:build unix

package tui

import (
	"os"

	tea "github.com/charmbracelet/bubbletea"
)

func runEditor(m tea.Model) (tea.Model, error) { return tea.NewProgram(m).Run() }

// ponytail: char device minus /dev/null, which is a char device too and is
// the usual way to run non-interactively. Other non-tty char devices
// (/dev/zero) would still pass; a TCGETS ioctl per OS fixes that if needed.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(st, null)
}
