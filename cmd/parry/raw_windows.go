package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/shell"
)

func (s *session) initPowerShell() func() {
	if s.guarded {
		return nil
	}
	path := shell.Path()
	if path == "" || strings.EqualFold(filepath.Base(path), "cmd.exe") {
		return nil
	}
	p := &exec.PowerShell{Path: path}
	s.rawPowerShell = func(ctx context.Context, command, cwd string, timeout time.Duration) exec.Result {
		return p.RunRaw(ctx, &s.directories, command, cwd, timeout, os.Stdout, os.Stderr, s.policy)
	}
	return p.Close
}
