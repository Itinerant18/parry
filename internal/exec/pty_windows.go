package exec

import (
	"context"
	"time"
)

type PTYShell struct{}

func NewPTYShell() *PTYShell { return &PTYShell{} }
func (*PTYShell) Close()     {}
func (*PTYShell) Run(_ context.Context, _ string, cwd string, _ time.Duration) Result {
	return Result{ExitCode: 126, NewCWD: cwd, Stderr: "Persistent PTY mode is unavailable on Windows"}
}
