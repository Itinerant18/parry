package exec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/sandbox"
	"mvdan.cc/sh/v3/syntax"
)

// Result captures execution status, updated working directory, and bounded streams.
type Result struct {
	ExitCode int
	Stdout   string
	Stderr   string
	NewCWD   string
	TimedOut bool
	Canceled bool
}

// The startup banner, mode switches and command launches share one probe.
// Automatic execution stays off in v0.1 even if the probe succeeds.
var sessionSandbox = sync.OnceValue(func() sandbox.Selection {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return sandbox.Startup(ctx, false)
})

func SandboxAvailable() (string, bool) {
	s := sessionSandbox()
	return s.Backend.Name(), s.Available
}

// Run streams child output to the terminal.
func Run(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration) Result {
	return RunTo(ctx, command, cwd, readOnly, timeout, os.Stdout, os.Stderr)
}

// RunTo is Run with explicit output writers; the 16 KiB capture rings fill
// either way. Interactive programs need the real terminal, so with any other
// writer they are refused instead of handed the TTY.
func RunTo(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration, stdout, stderr io.Writer) Result {
	return RunWithPolicy(ctx, command, cwd, readOnly, timeout, stdout, stderr, safety.Policy{})
}

// RunWithPolicy repeats the final hard-block check with the same trusted
// policy that was used for launch authorization. Never take policy from RPC.
func RunWithPolicy(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration, stdout, stderr io.Writer, rules safety.Policy) Result {
	return new(DirectoryState).RunWithPolicy(ctx, command, cwd, readOnly, timeout, stdout, stderr, rules)
}

// RunWithPolicy shares directory history between successive approved commands.
func (d *DirectoryState) RunWithPolicy(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration, stdout, stderr io.Writer, rules safety.Policy) Result {
	return d.runWithPolicy(ctx, command, cwd, readOnly, timeout, stdout, stderr, rules, false)
}

// CaptureAgent always selects the probed kernel backend, including for help
// probes. No terminal, shell startup environment or cloud keys are inherited.
func CaptureAgent(ctx context.Context, command, cwd string, timeout time.Duration) Result {
	if !sessionSandbox().Available {
		return Result{ExitCode: 126, NewCWD: cwd, Stderr: "kernel sandbox unavailable"}
	}
	return new(DirectoryState).runWithPolicy(ctx, command, cwd, true, timeout, io.Discard, io.Discard, safety.Policy{}, true)
}

func (d *DirectoryState) runWithPolicy(ctx context.Context, command, cwd string, readOnly bool, timeout time.Duration, stdout, stderr io.Writer, rules safety.Policy, agent bool) Result {
	if strings.TrimSpace(command) == "" {
		return Result{NewCWD: cwd}
	}
	if ctx.Err() != nil {
		return interrupted(cwd, ctx.Err())
	}
	// The REPL handles approval. Enforce absolute denials here too, including
	// for callers using the AST-only fallback or a direct TTY handoff.
	verdict := safety.AnalyzeWithPolicy(command, readOnly, rules)
	if verdict.ApprovalPolicy == safety.PolicyHardBlock {
		return failureTo(stderr, cwd, 126, errors.New("blocked by safety policy"))
	}
	changesDir := slices.ContainsFunc(verdict.ParsedBinaries, func(bin string) bool {
		return bin == "cd" || bin == "pushd" || bin == "popd"
	})
	if !agent && (changesDir || slices.Contains(verdict.ParsedBinaries, "dirs")) {
		if args, ok := directoryArgs(command); ok {
			return d.builtin(args, cwd, stdout, stderr)
		}
	}

	var backend sandbox.Backend = sandbox.NoopFallbackBackend{}
	if readOnly {
		backend = sessionSandbox().Backend
	}
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	if agent {
		shell = "/bin/sh"
	}
	policy := sandbox.Policy{ReadOnly: readOnly, IsolateNetwork: agent}
	// A foreground terminal session owns the keyboard: parry's stdout is the
	// terminal and parry's group is the terminal's foreground group. Agents,
	// --json, MCP, parryd and tests never qualify and keep /dev/null stdin.
	foreground := stdout == os.Stdout && !agent && foregroundTTY(os.Stdin)
	if IsInteractive(command) || (foreground && WantsTTY(command)) {
		if stdout != os.Stdout {
			return failureTo(stderr, cwd, 126, errors.New("interactive command needs a terminal"))
		}
		return runInteractiveTTY(d.child(backend.WrapCommand(shell, command, cwd, policy)))
	}

	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var dirFile *os.File
	if !readOnly && changesDir {
		var err error
		dirFile, err = cwdCapture()
		if err != nil {
			return failureTo(stderr, cwd, 1, err)
		}
		// A fixed trap avoids shell interpolation of the temporary filename
		// or user input and preserves the status of the original command.
		command = "trap 'command pwd -P >&3' EXIT\n" + command
	}
	c := d.child(backend.WrapCommand(shell, command, cwd, policy))
	if agent {
		c.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	}
	if dirFile != nil {
		c.ExtraFiles = []*os.File{dirFile}
	}
	// Unknown prompts (read, input(), passphrases, CLI wizards) read the real
	// terminal instead of hitting EOF. Sandboxed runs keep /dev/null: without
	// bwrap's --new-session (macOS sandbox-exec) a foreground child could
	// inject keystrokes into parry with TIOCSTI after it exits.
	if foreground && !readOnly {
		c.Stdin = os.Stdin
	}
	res := runCaptured(ctx, c, stdout, stderr)
	if dirFile != nil {
		if !res.Canceled && !res.TimedOut {
			res.NewCWD = capturedDir(dirFile, cwd)
			if res.NewCWD != cwd {
				d.prevCWD = cwd
			}
		}
		if err := dirFile.Close(); err != nil {
			fmt.Fprintln(os.Stderr, "parry: closing cwd capture:", err)
		}
	}
	return res
}

func failure(cwd string, code int, err error) Result {
	return failureTo(os.Stderr, cwd, code, err)
}

func failureTo(w io.Writer, cwd string, code int, err error) Result {
	_, _ = fmt.Fprintln(w, err) // Result also carries the original error.
	return Result{ExitCode: code, Stderr: err.Error(), NewCWD: cwd}
}

func interrupted(cwd string, err error) Result {
	if errors.Is(err, context.DeadlineExceeded) {
		return Result{NewCWD: cwd, TimedOut: true, ExitCode: 124}
	}
	return Result{NewCWD: cwd, Canceled: true, ExitCode: 130}
}

// DirectoryState belongs to one serial non-PTY session. The caller keeps
// the current directory in Result.NewCWD. No process-wide chdir or setenv.
type DirectoryState struct {
	prevCWD string
	stack   []string // saved directories, most recent last
}

func (d *DirectoryState) child(c *exec.Cmd) *exec.Cmd {
	if d.prevCWD != "" {
		c.Env = append(c.Environ(), "OLDPWD="+d.prevCWD)
	}
	return c
}

// Only intercept a standalone builtin with literal arguments. In particular
// never discard a redirect, assignment, substitution or second statement.
func directoryArgs(command string) ([]string, bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil || len(f.Stmts) != 1 {
		return nil, false
	}
	st := f.Stmts[0]
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(call.Assigns) != 0 || len(st.Redirs) != 0 || st.Background || st.Negated || st.Coprocess {
		return nil, false
	}
	args := []string{call.Args[0].Lit()}
	switch args[0] {
	case "cd", "pushd", "popd", "dirs":
	default:
		return nil, false
	}
	if args[0] == "cd" && len(call.Args) > 1 && strings.HasPrefix(call.Args[1].Lit(), "-") && call.Args[1].Lit() != "-" && call.Args[1].Lit() != "--" {
		return nil, false
	}
	for _, w := range call.Args[1:] {
		var b strings.Builder
		for _, part := range w.Parts {
			switch p := part.(type) {
			case *syntax.Lit:
				val := strings.ReplaceAll(p.Value, "\\ ", " ")
				if strings.ContainsAny(val, "\\*?[]{}") {
					return nil, false
				}
				if b.Len() == 0 && strings.HasPrefix(val, "~") {
					if val != "~" && !strings.HasPrefix(val, "~/") {
						return nil, false
					}
					if os.Getenv("HOME") == "" {
						return nil, false
					}
					val = os.Getenv("HOME") + val[1:]
				}
				b.WriteString(val)
			case *syntax.SglQuoted:
				if p.Dollar {
					return nil, false
				}
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				if p.Dollar {
					return nil, false
				}
				for _, inner := range p.Parts {
					lit, ok := inner.(*syntax.Lit)
					if !ok || strings.Contains(lit.Value, "\\") {
						return nil, false
					}
					b.WriteString(lit.Value)
				}
			default:
				return nil, false
			}
		}
		args = append(args, b.String())
	}
	return args, true
}

func (d *DirectoryState) builtin(args []string, cwd string, stdout, stderr io.Writer) Result {
	bin, args := args[0], args[1:]
	fail := func(msg string) Result {
		return failureTo(stderr, cwd, 1, errors.New(bin+": "+msg))
	}
	out := &boundedBuffer{max: maxCaptureBytes}
	w := io.MultiWriter(stdout, out)
	home := os.Getenv("HOME")
	if bin == "dirs" {
		var flags string
		for _, arg := range args {
			if !strings.HasPrefix(arg, "-") || len(arg) < 2 || strings.Trim(arg[1:], "clpv") != "" {
				return fail("expected -c, -l, -p or -v")
			}
			flags += arg[1:]
		}
		if strings.Contains(flags, "c") {
			d.stack = nil
		} else {
			d.printDirs(w, cwd, flags)
		}
		return Result{NewCWD: cwd, Stdout: out.String()}
	}
	endOptions := len(args) > 0 && args[0] == "--"
	if endOptions {
		args = args[1:]
	}
	if len(args) > 1 || (bin == "popd" && len(args) > 0) {
		return fail("too many arguments")
	}
	target, printPath := home, false
	switch {
	case len(args) == 0 && bin != "cd":
		if len(d.stack) == 0 {
			return fail("directory stack empty")
		}
		target = d.stack[len(d.stack)-1]
	case len(args) == 0:
		if home == "" {
			return fail("HOME not set")
		}
	case bin == "cd" && args[0] == "-":
		target, printPath = d.prevCWD, true
		if target == "" {
			target = os.Getenv("OLDPWD")
		}
		if target == "" {
			return fail("OLDPWD not set")
		}
	default:
		target = args[0]
		if !endOptions && strings.HasPrefix(target, "-") {
			return fail("unsupported option: " + target)
		}
	}
	if target == "" {
		return fail("empty directory name")
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(cwd, target)
	}
	dir, err := filepath.Abs(target)
	if err != nil {
		return fail(err.Error())
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fail(err.Error())
	}
	if !info.IsDir() {
		return fail("not a directory: " + dir)
	}
	// Commit both changes only after validating the destination, including
	// on popd when the saved directory may have disappeared.
	d.prevCWD = cwd
	switch bin {
	case "pushd":
		if len(args) == 0 {
			d.stack[len(d.stack)-1] = cwd
		} else {
			d.stack = append(d.stack, cwd)
		}
	case "popd":
		d.stack = d.stack[:len(d.stack)-1]
	}
	if bin != "cd" {
		d.printDirs(w, dir, "")
	} else if printPath {
		_, _ = fmt.Fprintln(w, dir)
	}
	return Result{NewCWD: dir, Stdout: out.String()}
}

func (d *DirectoryState) printDirs(w io.Writer, cwd, flags string) {
	home := os.Getenv("HOME")
	for i := 0; i <= len(d.stack); i++ {
		dir := cwd
		if i > 0 {
			dir = d.stack[len(d.stack)-i]
		}
		if !strings.Contains(flags, "l") && home != "" && (dir == home || strings.HasPrefix(dir, home+"/")) {
			dir = "~" + dir[len(home):]
		}
		if strings.Contains(flags, "v") {
			_, _ = fmt.Fprintf(w, "%2d  ", i)
		}
		sep := " "
		if i == len(d.stack) || strings.ContainsAny(flags, "pv") {
			sep = "\n"
		}
		_, _ = io.WriteString(w, dir+sep)
	}
}

// Unlink immediately so cleanup does not depend on the shell's exit path.
func cwdCapture() (*os.File, error) {
	f, err := os.CreateTemp("", "parry_cwd_*")
	if err != nil {
		return nil, err
	}
	if err = os.Remove(f.Name()); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func capturedDir(f *os.File, fallback string) string {
	// fd 3 is accessible to the child. Never trust arbitrary contents or size.
	var buf [4097]byte
	n, err := f.ReadAt(buf[:], 0)
	if err != io.EOF || n == 0 || buf[n-1] != '\n' {
		return fallback
	}
	dir := string(buf[:n-1])
	if !filepath.IsAbs(dir) {
		return fallback
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return fallback
	}
	return dir
}

var interactiveBinaries = map[string]bool{
	"vim": true, "nvim": true, "vi": true, "nano": true, "less": true,
	"more": true, "man": true, "htop": true, "top": true, "ssh": true,
	"tmux": true, "screen": true, "zless": true,
}

// ttyPrograms want the whole terminal whenever a person is at it: full-screen
// TUIs, file managers, pagers and debuggers.
var ttyPrograms = map[string]bool{
	"emacs": true, "micro": true, "hx": true, "helix": true, "btop": true, "sftp": true,
	"zellij": true, "fzf": true, "lazygit": true, "lazydocker": true, "k9s": true, "tig": true,
	"ranger": true, "yazi": true, "mc": true, "vifm": true, "info": true, "gdb": true, "lldb": true, "ncdu": true,
}

// clients are database and AI CLIs: sessions unless given a one-shot query.
var clients = map[string]bool{
	"psql": true, "mysql": true, "mariadb": true, "sqlite3": true, "duckdb": true, "redis-cli": true,
	"mongosh": true, "usql": true, "claude": true, "codex": true, "aider": true, "gemini": true, "opencode": true,
}

// repls are interactive only without a script, an eval flag or a version or
// help query: "python3" is a REPL, "python3 x.py" and "python3 -c ..." are not.
var repls = map[string]bool{
	"python": true, "python3": true, "ipython": true, "ptpython": true, "node": true, "deno": true,
	"bun": true, "irb": true, "pry": true, "lua": true, "luajit": true, "ghci": true, "iex": true,
	"julia": true, "jshell": true, "R": true, "bc": true, "erl": true, "utop": true, "ocaml": true,
	"bash": true, "zsh": true, "sh": true, "fish": true, "dash": true, "pwsh": true,
}

// oneShotFlags turn a TUI client into a batch command: psql -c, mysql -e,
// claude -p, aider --message.
var oneShotFlags = map[string]bool{
	"-c": true, "-e": true, "-f": true, "-p": true, "--command": true, "--execute": true,
	"--file": true, "--print": true, "--eval": true, "--message": true, "-m": true, "--batch": true,
	"--version": true, "--help": true,
}

// positionals counts arguments that are neither flags nor a flag's value.
// ponytail: guesses that a flag before a bare word takes it as a value.
func positionals(args []string) int {
	n := 0
	for k, a := range args {
		if !strings.HasPrefix(a, "-") && (k == 0 || !strings.HasPrefix(args[k-1], "-")) {
			n++
		}
	}
	return n
}

var batchFlags = map[string]bool{
	"-c": true, "-e": true, "-m": true, "-p": true, "-h": true, "-v": true, "-V": true,
	"--eval": true, "--print": true, "--version": true, "--help": true, "-Command": true, "-File": true,
}

// WantsTTY extends IsInteractive for a person at a foreground terminal. It
// only picks the Path B handoff; it never changes the safety verdict.
// ponytail: first word only, so "env X=1 python3" stays captured (stdin
// still reaches it); unwrap wrappers here if that matters.
func WantsTTY(cmd string) bool {
	if IsInteractive(cmd) {
		return true
	}
	// Piped or redirected input is a script, not a session.
	if strings.ContainsAny(cmd, "|<>;&`\n") || strings.Contains(cmd, "$(") {
		return false
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return false
	}
	base, args := filepath.Base(fields[0]), fields[1:]
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	has := func(flags ...string) bool {
		return slices.ContainsFunc(args, func(a string) bool { return slices.Contains(flags, a) })
	}
	switch {
	case base == "sudo" || base == "su" || base == "passwd":
		// Password prompts open /dev/tty, which captured runs do not have.
		return true
	case (base == "sqlite3" || base == "duckdb") && positionals(args) > 1,
		base == "redis-cli" && positionals(args) > 0,
		(base == "codex" || base == "gemini") && sub == "exec":
		return false // One-shot query: keep capture and the AI timeout.
	case clients[base]:
		return !slices.ContainsFunc(args, func(a string) bool {
			name, _, _ := strings.Cut(a, "=")
			return oneShotFlags[name]
		})
	case ttyPrograms[base]:
		return true
	case base == "php":
		return has("-a")
	case (base == "deno" || base == "bun") && sub == "repl":
		return true
	case base == "podman" || base == "nerdctl":
		return IsInteractive("docker " + strings.Join(args, " "))
	case base == "ollama":
		return sub == "run" && len(args) == 2
	case base == "crontab":
		return has("-e")
	case base == "npm" || base == "pnpm" || base == "yarn":
		return sub == "init" && !has("-y", "--yes")
	case base == "gh":
		return len(args) >= 2 && args[0] == "auth" && args[1] == "login"
	case base == "aws":
		return sub == "configure"
	case base == "terraform" || base == "tofu":
		return (sub == "apply" || sub == "destroy") && !has("-auto-approve", "--auto-approve")
	case base == "git":
		return gitWantsTTY(args)
	case !repls[base]:
		return false
	}
	for _, a := range args {
		if !strings.HasPrefix(a, "-") || batchFlags[a] {
			return false
		}
	}
	return true
}

func gitWantsTTY(args []string) bool {
	if len(args) == 0 {
		return false
	}
	rest := args[1:]
	short := func(letters string) bool {
		return slices.ContainsFunc(rest, func(a string) bool {
			return len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a[1:], letters)
		})
	}
	long := func(names ...string) bool {
		return slices.ContainsFunc(rest, func(a string) bool {
			return slices.ContainsFunc(names, func(n string) bool { return a == n || strings.HasPrefix(a, n+"=") })
		})
	}
	switch args[0] {
	case "rebase":
		return short("i") || long("--interactive")
	case "add":
		return short("ip") || long("--interactive", "--patch")
	case "commit":
		// Without a message source git opens $EDITOR.
		return !short("mFC") && !long("--message", "--file", "--no-edit", "--reuse-message")
	}
	return false
}

// IsInteractive reports whether cmd needs direct TTY control (Path B).
func IsInteractive(cmd string) bool {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return false
	}
	base := filepath.Base(fields[0])
	if interactiveBinaries[base] {
		return true
	}
	if base != "docker" && base != "kubectl" {
		return false
	}
	var interactive, tty bool
	for _, arg := range fields[1:] {
		switch {
		case arg == "--":
			return interactive && tty
		case arg == "--interactive" || arg == "--stdin":
			interactive = true
		case arg == "--tty":
			tty = true
		case strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--"):
			interactive = interactive || strings.Contains(arg, "i")
			tty = tty || strings.Contains(arg, "t")
		}
	}
	return interactive && tty
}

func runInteractiveTTY(c *exec.Cmd) Result {
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Keep the child in the terminal foreground group and let it handle
	// Ctrl+C natively. Notify avoids inheriting SIG_IGN across exec.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	err := c.Run()
	if err != nil && c.ProcessState == nil {
		return failure(c.Dir, 127, err)
	}
	code := exitCodeFromErr(err)
	return Result{ExitCode: code, NewCWD: c.Dir, Canceled: code == 130}
}

func runCaptured(ctx context.Context, c *exec.Cmd, stdout, stderr io.Writer) Result {
	if ctx.Err() != nil {
		return interrupted(c.Dir, ctx.Err())
	}
	out, errOut := &boundedBuffer{max: maxCaptureBytes}, &boundedBuffer{max: maxCaptureBytes}
	c.Stdout = io.MultiWriter(stdout, out)
	c.Stderr = io.MultiWriter(stderr, errOut)
	// A background group reading the terminal would stop on SIGTTIN; a new
	// session reads it freely and keeps the same -pgid teardown below.
	if c.Stdin == os.Stdin {
		prepareSession(c)
	} else {
		prepareProcessGroup(c)
	}
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	if err := c.Start(); err != nil {
		return failureTo(stderr, c.Dir, 127, err)
	}
	done := make(chan int, 1)
	go func() { done <- exitCodeFromErr(c.Wait()) }()
	res := Result{NewCWD: c.Dir}
	select {
	case code := <-done:
		res.ExitCode = code
		res.Canceled = code == 130
	case <-interrupts:
		res = interrupted(c.Dir, context.Canceled)
		terminateProcessGroup(c.Process.Pid)
		<-done // Always reap. The interrupt determines the reported status.
	case <-ctx.Done():
		res = interrupted(c.Dir, ctx.Err())
		terminateProcessGroup(c.Process.Pid)
		<-done
	}
	res.Stdout, res.Stderr = out.String(), errOut.String()
	return res
}
