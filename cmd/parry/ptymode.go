package main

import (
	"fmt"
	"runtime"
	"slices"

	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/tui"
)

// setPTY toggles Path C. The shell itself starts lazily on the first raw
// command, so enabling it costs nothing at startup.
func (s *session) setPTY(on bool) {
	if on && runtime.GOOS == "windows" {
		fmt.Println(tui.Warn("Persistent PTY mode is unavailable on Windows. Commands run in fresh processes."))
		return
	}
	if s.ptyShell != nil {
		s.ptyShell.Close()
		s.ptyShell = nil
	}
	s.ptyMode, s.pty = on, nil
	if on {
		s.ptyShell = exec.NewPTYShell()
		s.pty = s.ptyShell.Run
	}
}

func (s *session) togglePTY() {
	s.setPTY(!s.ptyMode)
	if runtime.GOOS == "windows" {
		return
	}
	if s.ptyMode {
		fmt.Println(tui.Warn("PTY shell ON.") + " Raw [RW] commands share one persistent bash (env, aliases, cwd persist; stdin is /dev/null)." +
			" It cannot answer prompts: anything typed while a command runs is discarded (and echoes locally)." +
			" AST checks see the command text, not alias or function expansions. AI, read-only and sandboxed runs stay isolated.")
		return
	}
	fmt.Println("PTY shell OFF. Raw commands run as fresh subprocesses.")
}

// usePTY limits the persistent shell to user-typed raw commands in [RW].
// Anything sandboxed, automatic or AI-generated stays on a fresh subprocess
// so an alias defined in the shell can never change what an approved
// command means. Interactive programs keep the direct TTY handoff, and
// unparseable text is never fed to a shell that would wait for more input.
func (s *session) usePTY(a *approval, v safety.SafetyVerdict) bool {
	return s.ptyMode && s.pty != nil && a.Route() == "shell" && !a.Sandboxed() && !s.readOnly &&
		!exec.WantsTTY(a.Command()) && !slices.Contains(v.DetectedHazards, "parse_error")
}
