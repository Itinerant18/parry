//go:build unix

// Command parryd serves the headless Parry core to local, same-user clients.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/llm"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "parryd:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 1 {
		return errors.New("usage: parryd (configure through the user config or PARRY_* environment)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	cfg, err := config.Load(cwd)
	if err != nil {
		return errors.New("cannot load user configuration")
	}
	if len(cfg.Warnings) > 0 {
		fmt.Fprintln(os.Stderr, "parryd: invalid repository policy, command reviews disabled until corrected")
	}
	client, err := core.Connect(core.Provider(llm.Config{}, cfg.User, os.Getenv))
	if err != nil {
		return err
	}
	logger, err := audit.NewDefaultLogger()
	if err != nil {
		return err
	}
	name, available := exec.SandboxAvailable()
	timeout := cfg.User.Timeout
	if timeout == 0 {
		timeout = 30
	}
	svc := server{cwd: cwd, client: client, logger: logger, timeout: time.Duration(timeout) * time.Second,
		sandbox: name, available: available, lockRO: cfg.User.ReadOnly}
	socket, err := listen(filepath.Dir(logger.Path))
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "parryd: %s (read-only by default, %s, network reachable)\n", socket.Addr(), name)
	if !available {
		fmt.Fprintln(os.Stderr, "[AST-ONLY] read-only execution disabled without a kernel sandbox")
	}
	return svc.serve(ctx, socket)
}

// The directory is already private before bind. Hold its advisory lock until
// the listener closes, so simultaneous startups cannot race stale recovery.
type listener struct {
	*net.UnixListener
	dir  *os.File
	info os.FileInfo
}

func listen(dir string) (*listener, error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = d.Close()
		}
	}()
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("private, owned .parry directory required")
	}
	if err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, fmt.Errorf("cannot lock .parry (already running?): %w", err)
	}
	path := filepath.Join(dir, "parryd.sock")
	if prior, e := os.Lstat(path); e == nil {
		if prior.Mode()&os.ModeSocket == 0 || prior.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, errors.New("refusing to replace non-socket or foreign socket")
		}
		c, e := net.DialTimeout("unix", path, 250*time.Millisecond)
		if e == nil {
			_ = c.Close()
			return nil, errors.New("socket already active")
		}
		current, statErr := os.Lstat(path)
		if !errors.Is(e, syscall.ECONNREFUSED) || statErr != nil || !os.SameFile(prior, current) {
			return nil, errors.New("cannot verify stale socket")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	info, err = os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		_ = ln.Close()
		return nil, errors.New("could not secure socket")
	}
	ln.SetUnlinkOnClose(false)
	ok = true
	return &listener{ln, d, info}, nil
}

func (l *listener) cleanup() {
	_ = l.Close()
	path := l.Addr().String()
	if fi, err := os.Lstat(path); err == nil && os.SameFile(fi, l.info) {
		_ = os.Remove(path)
	}
	_ = l.dir.Close()
}

func sameUser(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	allowed := false
	err = raw.Control(func(fd uintptr) { uid, e := peerUID(fd); allowed = e == nil && uid == uint32(os.Geteuid()) })
	return err == nil && allowed
}

type server struct {
	cwd, sandbox      string
	available, lockRO bool
	client            llm.Connector
	logger            *audit.Logger
	timeout           time.Duration
}

func (s *server) serve(parent context.Context, l *listener) error {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	var wg sync.WaitGroup
	defer func() { stop(); cancel(); wg.Wait(); l.cleanup() }()
	slots := make(chan struct{}, 32)
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !sameUser(conn) {
			_ = conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() { defer func() { <-slots }(); s.handle(ctx, conn) })
		default:
			_ = conn.Close()
		}
	}
}
