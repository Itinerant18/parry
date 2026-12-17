// Package sandbox isolates read-only shell processes. It does not decide
// whether a command is safe to execute. That decision belongs to safety.
package sandbox

import (
	"context"
	"errors"
	"os/exec"
	"runtime"

	native "github.com/Itinerant18/parry/internal/shell"
)

type Policy struct {
	ReadOnly       bool
	IsolateNetwork bool
}

type Backend interface {
	Name() string
	Probe(context.Context) error
	WrapCommand(shell, command, cwd string, policy Policy) *exec.Cmd
}

// Selection is fixed for a session. A failed probe must not permit automatic
// execution, even if an executable was present on PATH.
type Selection struct {
	Backend   Backend
	Available bool
	AutoRead  bool
	ProbeErr  error
}

func Startup(ctx context.Context, requestAutoRead bool) Selection {
	var backend Backend = NoopFallbackBackend{}
	switch runtime.GOOS {
	case "linux":
		path, err := exec.LookPath("bwrap")
		if err != nil {
			return fallback(err)
		}
		backend = BubblewrapBackend{Path: path}
	case "darwin":
		backend = SandboxExecBackend{}
	}
	return probe(ctx, backend, requestAutoRead)
}

func probe(ctx context.Context, b Backend, requestAutoRead bool) Selection {
	if err := b.Probe(ctx); err != nil {
		return fallback(err)
	}
	return Selection{Backend: b, Available: true, AutoRead: requestAutoRead}
}

func fallback(err error) Selection {
	return Selection{Backend: NoopFallbackBackend{}, ProbeErr: err}
}

// NoopFallbackBackend provides no kernel protection. The caller must enforce
// AST policy, warn the user, and keep automatic execution disabled.
type NoopFallbackBackend struct{}

func (NoopFallbackBackend) Name() string { return "[AST-ONLY]" }
func (NoopFallbackBackend) Probe(context.Context) error {
	return errors.New("kernel sandbox unavailable")
}
func (NoopFallbackBackend) WrapCommand(shell, command, cwd string, _ Policy) *exec.Cmd {
	return native.Command(shell, command, cwd)
}

// SandboxExecBackend restricts filesystem writes. The default policy does not isolate network
// access, limit resource consumption, or prevent reading sensitive files.
type SandboxExecBackend struct{}

const seatbelt = "/usr/bin/sandbox-exec"
const readOnlyProfile = "(version 1)(allow default)(deny file-write*)"

func (SandboxExecBackend) Name() string { return "macOS sandbox-exec" }
func (SandboxExecBackend) Probe(ctx context.Context) error {
	return exec.CommandContext(ctx, seatbelt, "-p", readOnlyProfile, "/usr/bin/true").Run()
}
func (SandboxExecBackend) WrapCommand(shell, command, cwd string, p Policy) *exec.Cmd {
	if !p.ReadOnly {
		return NoopFallbackBackend{}.WrapCommand(shell, command, cwd, p)
	}
	profile := readOnlyProfile
	if p.IsolateNetwork {
		profile += "(deny network*)"
	}
	c := exec.Command(seatbelt, "-p", profile, shell, "-c", command)
	c.Dir = cwd
	return c
}

// BubblewrapBackend uses the same namespace configuration for probe and run.
// The PID namespace also contains descendants which start their own session.
// Filesystem isolation does not block network or local socket access.
type BubblewrapBackend struct{ Path string }

func (BubblewrapBackend) Name() string { return "Linux bubblewrap" }
func (b BubblewrapBackend) executable() string {
	if b.Path == "" {
		return "bwrap"
	}
	return b.Path
}
func bubblewrapArgs(args ...string) []string {
	return append([]string{"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
		"--die-with-parent", "--new-session", "--unshare-pid", "--"}, args...)
}
func (b BubblewrapBackend) Probe(ctx context.Context) error {
	return exec.CommandContext(ctx, b.executable(), bubblewrapArgs("/bin/true")...).Run()
}
func (b BubblewrapBackend) WrapCommand(shell, command, cwd string, p Policy) *exec.Cmd {
	if !p.ReadOnly {
		return NoopFallbackBackend{}.WrapCommand(shell, command, cwd, p)
	}
	args := bubblewrapArgs(shell, "-c", command)
	if p.IsolateNetwork {
		args = append([]string{"--unshare-net"}, args...)
	}
	c := exec.Command(b.executable(), args...)
	c.Dir = cwd
	return c
}
