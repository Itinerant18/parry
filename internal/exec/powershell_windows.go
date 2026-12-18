package exec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Itinerant18/parry/internal/safety"
	"golang.org/x/sys/windows"
)

// PowerShell is owned by one serial REPL. Functions and aliases in this
// process can change what a command means. Only explicit raw [RW] input
// may use it, after the same approval and policy checks as a fresh launch.
type PowerShell struct {
	Path   string
	worker *powerWorker
}

type powerWorker struct {
	input          io.WriteCloser
	output         chan powerChunk
	closing        chan struct{}
	done           chan struct{}
	stop, closeJob func()
	exitCode       int
}

type powerChunk struct {
	stderr bool
	data   []byte
}

type powerWriter struct {
	w      *powerWorker
	stderr bool
}

func (p powerWriter) Write(b []byte) (int, error) {
	select {
	case p.w.output <- powerChunk{p.stderr, bytes.Clone(b)}:
		return len(b), nil
	case <-p.w.closing:
		return 0, io.ErrClosedPipe
	}
}

// A fixed loop instead of PowerShell's interactive "-Command -" reader
// avoids prompts, echo and continuation mode. Input lines contain a random
// nonce and two base64 fields. No user data is interpolated into the driver.
// Dot-source in this scope for persistence. Capture $? inside the script,
// before Out-Default formats objects or another statement changes it.
const powerLoop = `
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
while ($null -ne ($__parryLine = [Console]::ReadLine())) {
    $__parryId, $__parryDir, $__parryText = $__parryLine.Split(' ')
    $__parryCode = 0
    try {
        $__parryDir = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($__parryDir))
        Microsoft.PowerShell.Management\Set-Location -LiteralPath $__parryDir -ErrorAction Stop
        $__parryText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($__parryText))
        $global:LASTEXITCODE = 0
        . ([scriptblock]::Create($__parryText + [Environment]::NewLine + 'if (!$?) { $__parryCode = if ($LASTEXITCODE) { $LASTEXITCODE } else { 1 } }')) | Microsoft.PowerShell.Core\Out-Default
    } catch {
        $__parryCode = 1
        [Console]::Error.WriteLine($_.ToString())
    }
    $__parryMarker = [string][char]30 + $__parryId + ':'
    [Console]::Error.WriteLine($__parryMarker)
    [Console]::Out.WriteLine($__parryMarker + $__parryCode + ':' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($PWD.ProviderPath)))
}
`

func (p *PowerShell) start(cwd string) error {
	c := exec.Command(p.Path, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", powerLoop)
	c.Dir = cwd
	// Only Parry handles console interrupts. The job owns the entire tree.
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	input, err := c.StdinPipe()
	if err != nil {
		return err
	}
	w := &powerWorker{input: input, output: make(chan powerChunk, 8), closing: make(chan struct{}), done: make(chan struct{})}
	c.Stdout, c.Stderr = powerWriter{w, false}, powerWriter{w, true}
	w.stop, w.closeJob, err = startGroup(c)
	if err != nil {
		_ = input.Close()
		return err
	}
	p.worker = w
	go func() {
		w.exitCode = exitCodeFromErr(c.Wait())
		close(w.done)
	}()
	return nil
}

// Close terminates descendants, unblocks pending output and reaps the shell.
func (p *PowerShell) Close() {
	if w := p.worker; w != nil {
		close(w.closing)
		w.stop()
		<-w.done
		w.closeJob()
		p.worker = nil
	}
}

// RunRaw preserves Parry's standalone cd, cd -, pushd and popd semantics.
// Each request resynchronizes PowerShell with the approved directory, even
// after a directory change by a separate command in another mode.
func (p *PowerShell) RunRaw(ctx context.Context, d *DirectoryState, command, cwd string, timeout time.Duration, stdout, stderr io.Writer, policy safety.Policy) Result {
	if ctx.Err() != nil {
		return interrupted(cwd, ctx.Err())
	}
	if safety.AnalyzeNative(command, false, policy).ApprovalPolicy == safety.PolicyHardBlock {
		return failureTo(stderr, cwd, 126, errors.New("blocked by safety policy"))
	}
	if args, ok := directoryArgs(command); ok {
		return d.builtin(args, cwd, stdout, stderr)
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if p.worker == nil {
		if err := p.start(cwd); err != nil {
			return failureTo(stderr, cwd, 127, err)
		}
	}
	w := p.worker
	id := rand.Text()
	encode := base64.StdEncoding.EncodeToString
	line := id + " " + encode([]byte(cwd)) + " " + encode([]byte(command)) + "\n"
	// A long paste can fill the pipe during startup. Keep cancellation live.
	sent := make(chan error, 1)
	go func() {
		_, err := io.WriteString(w.input, line)
		sent <- err
	}()
	prefix := []byte("\x1e" + id + ":")
	out, diag := newPowerStream(stdout), newPowerStream(stderr)
	for !out.done || !diag.done {
		select {
		case <-ctx.Done():
			p.Close()
			return interrupted(cwd, ctx.Err())
		case err := <-sent:
			if err != nil {
				p.Close()
				return failureTo(stderr, cwd, 1, errors.New("PowerShell input closed"))
			}
		case <-w.done:
			p.Close()
			return Result{NewCWD: cwd, ExitCode: w.exitCode, Stdout: out.tail.String(), Stderr: diag.tail.String(), SessionEnded: true}
		case chunk := <-w.output:
			stream := out
			if chunk.stderr {
				stream = diag
			}
			if err := stream.consume(chunk.data, prefix); err != nil {
				p.Close()
				return failureTo(stderr, cwd, 1, err)
			}
		}
	}
	status, encoded, ok := strings.Cut(out.payload, ":")
	code, err := strconv.Atoi(status)
	dir, decodeErr := base64.StdEncoding.DecodeString(encoded)
	next := string(dir)
	if !ok || err != nil || decodeErr != nil || !filepath.IsAbs(next) {
		p.Close()
		return failureTo(stderr, cwd, 1, errors.New("invalid PowerShell response"))
	}
	// PowerShell reports the long spelling of an 8.3 path (RUNNER~1). The
	// same directory must not count as a change or cd - would toggle.
	if strings.EqualFold(longPath(next), longPath(cwd)) {
		next = cwd
	} else {
		if info, err := os.Stat(next); err != nil || !info.IsDir() {
			p.Close()
			return failureTo(stderr, cwd, 1, errors.New("PowerShell left the filesystem"))
		}
		d.prevCWD = cwd
	}
	return Result{ExitCode: code, NewCWD: next, Stdout: out.tail.String(), Stderr: diag.tail.String()}
}

// Each pipe has its own barrier so delayed stderr cannot spill into the
// next command. Stream even unterminated lines and retain only the ring
// plus a possible partial marker (bounded even for malformed replies).
type powerStream struct {
	dst     io.Writer
	tail    *boundedBuffer
	pending []byte
	payload string
	done    bool
}

func newPowerStream(dst io.Writer) *powerStream {
	tail := &boundedBuffer{max: maxCaptureBytes}
	return &powerStream{dst: io.MultiWriter(dst, tail), tail: tail}
}

func (s *powerStream) consume(b, prefix []byte) error {
	b = append(s.pending, b...)
	s.pending = nil
	i := bytes.Index(b, prefix)
	if i < 0 {
		i = len(b)
		if j := bytes.LastIndexByte(b, prefix[0]); j >= 0 && bytes.HasPrefix(prefix, b[j:]) {
			i = j
			s.pending = b[i:]
		}
		_, err := s.dst.Write(b[:i])
		return err
	}
	if _, err := s.dst.Write(b[:i]); err != nil {
		return err
	}
	frame, rest, complete := bytes.Cut(b[i+len(prefix):], []byte{'\n'})
	if len(frame) > 128*1024 {
		return fmt.Errorf("oversized PowerShell response")
	}
	if !complete {
		s.pending = b[i:]
		return nil
	}
	s.payload, s.done = strings.TrimSuffix(string(frame), "\r"), true
	_, err := s.dst.Write(rest)
	return err
}

// longPath expands 8.3 short names (C:\PROGRA~1) to their long spelling.
// It returns the input unchanged when Windows cannot resolve it.
func longPath(p string) string {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return p
	}
	return windows.UTF16ToString(buf[:n])
}
