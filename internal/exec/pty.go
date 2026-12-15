//go:build unix

package exec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"mvdan.cc/sh/v3/syntax"
)

// PTYShell is Path C: one long-lived bash on a real PTY, so exported
// variables, aliases, functions, virtualenvs and cwd persist between raw
// shell commands. It starts lazily on first use and restarts after exit.
//
// SECURITY TRADE-OFF: aliases and functions defined in this shell change
// what a command name means, while the AST verdict only sees the text. The
// caller must keep every sandboxed or automatic run (read-only mode,
// auto-read, discovery, verification, help probes) on fresh Path A
// subprocesses and use this shell only for user-typed [RW] commands.
type PTYShell struct {
	mu   sync.Mutex
	ptmx *os.File
	cmd  *exec.Cmd
	out  chan []byte
	stop chan struct{}
}

// Markers carry a fresh random nonce per command. Output printed by the
// command itself cannot forge the end of a command without guessing it.
const markerIntro = "\x1b]7770;"

// NewPTYShell returns an unstarted shell.
func NewPTYShell() *PTYShell { return &PTYShell{} }

func (p *PTYShell) start() error {
	bash, err := exec.LookPath("bash")
	if err != nil {
		return errors.New("persistent PTY mode needs bash on PATH")
	}
	// --noediting turns readline off, so `stty -echo` really stops input
	// echo; no rc files keep startup output and prompts out of the stream.
	c := exec.Command(bash, "--noprofile", "--norc", "--noediting", "-i")
	c.Env = append(os.Environ(), "PS1=", "PS2=", "PS0=", "PROMPT_COMMAND=", "HISTFILE=")
	ptmx, err := pty.Start(c) // new session; the shell is its leader
	if err != nil {
		return err
	}
	_ = pty.InheritSize(os.Stdin, ptmx)
	p.ptmx, p.cmd, p.out, p.stop = ptmx, c, make(chan []byte, 64), make(chan struct{})
	// Goroutines get their own handles: a restart reassigns the fields.
	go read(ptmx, p.out)
	go resize(ptmx, p.stop)
	if _, err := io.WriteString(ptmx, "stty -echo; set +o history\n"); err != nil {
		p.close()
		return err
	}
	// Synchronize: wait for the first marker, discarding startup noise.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if res := p.run(ctx, ":", "", io.Discard); res.ExitCode != 0 {
		p.close()
		return errors.New("persistent shell did not start")
	}
	return nil
}

func read(ptmx *os.File, out chan<- []byte) {
	defer close(out)
	buf := make([]byte, 4096)
	for {
		n, err := ptmx.Read(buf)
		if n > 0 {
			out <- bytes.Clone(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// resize forwards terminal size changes for the shell's lifetime.
func resize(ptmx *os.File, stop <-chan struct{}) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	defer signal.Stop(ch)
	for {
		select {
		case <-ch:
			_ = pty.InheritSize(os.Stdin, ptmx)
		case <-stop:
			return
		}
	}
}

// close hangs up the PTY (SIGHUP to the shell and its jobs), then kills
// the shell's process group.
func (p *PTYShell) close() {
	if p.ptmx == nil {
		return
	}
	close(p.stop)
	_ = p.ptmx.Close()
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	_ = p.cmd.Wait()
	p.ptmx, p.cmd = nil, nil
}

// Close stops the shell; a later Run starts a fresh one.
func (p *PTYShell) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.close()
}

// Run executes command in the persistent shell, starting it in cwd first.
// Output streams to stdout and its tail is kept in a 16 KiB ring (the PTY
// merges stderr into stdout). The command's stdin is /dev/null.
func (p *PTYShell) Run(ctx context.Context, command, cwd string, timeout time.Duration) Result {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ptmx == nil {
		if err := p.start(); err != nil {
			return failure(cwd, 127, err)
		}
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return p.run(ctx, command, cwd, os.Stdout)
}

// staleMarker matches any end-of-command marker, for stripping leftovers of
// an earlier, interrupted command.
var staleMarker = regexp.MustCompile("\x1b\\]7770;[0-9a-f]+;[^\a]*\a")

func newMarker() (nonce string, prefix []byte) {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	nonce = hex.EncodeToString(b)
	return nonce, []byte(markerIntro + nonce + ";")
}

// markerLine prints the previous line's status and the shell's cwd. It is
// its own input line: a command killed by SIGINT makes interactive bash
// abort the rest of its line, and the command's stdin is /dev/null, so this
// line can never be swallowed as input.
func markerLine(nonce string) string {
	return "printf '\\033]7770;%s;%s;%s\\007' " + nonce + " \"$?\" \"$PWD\"\n"
}

func (p *PTYShell) run(ctx context.Context, command, cwd string, stdout io.Writer) Result {
	res := Result{NewCWD: cwd}
	ring := &boundedBuffer{max: maxCaptureBytes}
	emit := func(b []byte) {
		if len(b) > 0 {
			_, _ = stdout.Write(b)
			_, _ = ring.Write(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
		}
	}
	// Show stray output (finished background jobs) before the new command,
	// minus markers left over from an interrupted command.
	for drained := false; !drained; {
		select {
		case b, ok := <-p.out:
			if !ok {
				p.close()
				return failure(cwd, 127, errors.New("persistent shell exited"))
			}
			_, _ = stdout.Write(staleMarker.ReplaceAll(b, nil))
		default:
			drained = true
		}
	}
	nonce, prefix := newMarker()
	markers := [][]byte{prefix}
	line := ""
	if cwd != "" {
		q, err := syntax.Quote(cwd, syntax.LangBash)
		if err != nil {
			return failure(cwd, 1, err)
		}
		line = "cd -- " + q + " 2>/dev/null\n"
	}
	// The group is read completely before it runs.
	line += "{\n" + command + "\n} </dev/null\n" + markerLine(nonce)
	if _, err := io.WriteString(p.ptmx, line); err != nil {
		p.close()
		return failure(cwd, 127, err)
	}

	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	var kill, resync <-chan time.Time
	done := ctx.Done()
	var pending []byte
	stop := func() {
		// ^C makes the line discipline signal the foreground job and flush
		// queued input, which may include the marker line: re-send one.
		_, _ = p.ptmx.Write([]byte{3})
		resync = time.After(150 * time.Millisecond)
		if kill == nil {
			kill = time.After(2 * time.Second)
		}
	}
	for {
		select {
		case b, ok := <-p.out:
			if !ok {
				emit(pending)
				p.close()
				res.ExitCode, res.Stdout = 1, ring.String()
				if res.TimedOut {
					res.ExitCode = 124
				}
				return res
			}
			pending = append(pending, b...)
			if r, ok := p.finish(&res, &pending, markers, emit); ok {
				r.Stdout = ring.String()
				return r
			}
		case <-interrupts:
			// Ctrl+C reaches parry, not the PTY's session: forward it as the
			// terminal would, to the shell's foreground job.
			res.Canceled = true
			stop()
		case <-done:
			done = nil
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				res.TimedOut = true
			} else {
				res.Canceled = true
			}
			stop()
		case <-resync:
			resync = nil
			n, m := newMarker()
			markers = append(markers, m)
			_, _ = io.WriteString(p.ptmx, markerLine(n))
		case <-kill:
			// The job ignored SIGINT: hang up the whole shell. The next
			// command starts a fresh one.
			emit(pending)
			p.close()
			res.Stdout = ring.String()
			res.ExitCode = 130
			if res.TimedOut {
				res.ExitCode = 124
			}
			fmt.Fprintln(os.Stderr, "parry: persistent shell restarted (command did not stop)")
			return res
		}
	}
}

// finish emits output up to the first accepted marker and, once a marker is
// complete, fills in the status and cwd. It holds back only a tail that
// could still become a marker.
func (p *PTYShell) finish(res *Result, pending *[]byte, markers [][]byte, emit func([]byte)) (Result, bool) {
	buf := *pending
	at, size := -1, 0
	for _, m := range markers {
		if i := bytes.Index(buf, m); i >= 0 && (at < 0 || i < at) {
			at, size = i, len(m)
		}
	}
	if at < 0 {
		keep := min(len(buf), len(markers[0])-1)
		emit(buf[:len(buf)-keep])
		*pending = buf[len(buf)-keep:]
		return Result{}, false
	}
	emit(buf[:at])
	end := bytes.IndexByte(buf[at:], '\a')
	if end < 0 {
		*pending = buf[at:]
		return Result{}, false
	}
	status, pwd, _ := bytes.Cut(buf[at+size:at+end], []byte(";"))
	code, err := strconv.Atoi(string(status))
	if err != nil {
		code = 1
	}
	r := *res
	if len(pwd) > 0 {
		r.NewCWD = string(pwd)
	}
	r.ExitCode = code
	switch {
	case r.TimedOut:
		r.ExitCode = 124
	case r.Canceled || code == 130:
		r.Canceled, r.ExitCode = true, 130
	}
	return r, true
}
