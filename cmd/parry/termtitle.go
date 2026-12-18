package main

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Itinerant18/parry/internal/tui"
)

// terminalTitle is the OSC 0 sequence naming the window/tab after the folder.
// The name is sanitized: a hostile directory name must not smuggle escapes.
func terminalTitle(cwd string) string {
	return "\x1b]0;parry — " + folderLabel(cwd) + "\x07"
}

// folderLabel is the basename, or the whole path for a root such as "/" or "C:\".
func folderLabel(cwd string) string {
	name := tui.Sanitize(filepath.Base(cwd))
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = tui.Sanitize(cwd)
	}
	return name
}

// cwdSequence tells the terminal the live working directory so Duplicate Tab
// and Split Pane open there: OSC 9;9 for Windows Terminal, OSC 7 elsewhere.
func cwdSequence(goos, host, cwd string) string {
	if goos == "windows" {
		return "\x1b]9;9;" + tui.Sanitize(cwd) + "\x07"
	}
	u := url.URL{Scheme: "file", Host: host, Path: filepath.ToSlash(cwd)}
	return "\x1b]7;" + u.String() + "\x07"
}

// syncTerminal emits the title and cwd sequences when the folder changed
// (startup, cd, pushd, popd, cd -). Interactive sessions only: pipes, TERM=dumb
// and machine/check/mcp modes never reach a TTY here, so they emit nothing.
func (s *session) syncTerminal(goos string) {
	if !s.tty || s.cwd == "" || s.cwd == s.titledCWD {
		return
	}
	s.titledCWD = s.cwd
	host, _ := os.Hostname()
	_, _ = os.Stdout.WriteString(terminalTitle(s.cwd) + cwdSequence(goos, host, s.cwd))
}

// highlightPath renders the path with its final folder bold and accented.
func highlightPath(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 || i == len(p)-1 {
		return tui.Bold(tui.Accent(p))
	}
	return tui.Dim(p[:i+1]) + tui.Bold(tui.Accent(p[i+1:]))
}
