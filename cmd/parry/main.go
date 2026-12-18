package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/llm"
	"github.com/Itinerant18/parry/internal/redact"
	"github.com/Itinerant18/parry/internal/router"
	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/tui"
)

const maxDiagRetries = 2

// version is set at release time: -ldflags "-X main.version=v0.2.0".
var version = "dev"

type session struct {
	cwd                string
	directories        exec.DirectoryState
	readOnly, planOnly bool
	guarded            bool
	loadPolicy         func(string) (config.Loaded, error)
	timeout            time.Duration
	client             llm.Connector
	model              string
	localOnly          bool
	welcome            bool
	foundKey           string // vendor key variable seen at first run (name only)
	sandboxName        string
	hasSandbox         bool
	// run streams and capture discards child output; both are reached only
	// through execute, which consumes a single-use approval.
	run, capture func(context.Context, string, string, bool, time.Duration) exec.Result
	auditLogger  *audit.Logger
	history      []llm.HistorySnapshot
	typed        []string // lines entered this session, for Up/Down recall
	// gitCWD/gitHead cache where HEAD lives for the current directory.
	gitCWD, gitHead string
	gitPending      chan gitLookup // startup lookup for gitCWD, consumed once
	lastRollback    string
	now             func() time.Time // approval expiry clock; nil means time.Now

	// autoRead auto-runs READ_ONLY AI commands inside the kernel sandbox.
	// It is only ever true while hasSandbox is true (ADR-006).
	autoRead bool
	// ptyMode routes raw [RW] shell commands to a persistent PTY shell.
	ptyMode  bool
	pty      func(context.Context, string, string, time.Duration) exec.Result
	ptyShell *exec.PTYShell
	// rawPowerShell is installed only for unguarded Windows REPLs.
	rawPowerShell func(context.Context, string, string, time.Duration) exec.Result
	// help returns `<binary> --help` text for explain grounding.
	help map[string]string
	// lookPath resolves binaries for explain and the no-LLM fast path.
	lookPath func(string) (string, error)

	// Input. On a terminal each prompt is a short-lived Bubble Tea program
	// that releases raw mode before anything runs, so Path A/B children and
	// SIGINT handling see a normal terminal. Otherwise (pipes, TERM=dumb,
	// tests) lines come from scanner.
	tty     bool
	scanner *bufio.Scanner
	// pick is the target picker; nil selects the non-interactive v0.1
	// memory filter.
	pick func(header string, rows []string, preselected []bool) ([]int, error)

	// policy is the merged config policy; repoTools are the read-only tools
	// a repository .parry.yaml declared (they never auto-run).
	policy     safety.Policy
	repoTools  []string
	repoConfig string
	// titledCWD is the folder last announced to the terminal (OSC title/cwd).
	titledCWD string
}

func main() {
	// Agent entry points must not initialize providers, the REPL or a PTY.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "preview":
			os.Exit(previewCommand(os.Args[2:], os.Stdout))
		case "audit":
			if len(os.Args) == 3 && os.Args[2] == "repair" {
				os.Exit(auditRepair(os.Stdout, os.Stderr))
			}
			if (len(os.Args) != 3 && len(os.Args) != 4) || os.Args[2] != "verify" {
				fmt.Fprintln(os.Stderr, "usage: parry audit verify [previous-checkpoint] | parry audit repair")
				os.Exit(exitUsage)
			}
			checkpoint := ""
			if len(os.Args) == 4 {
				checkpoint = os.Args[3]
			}
			logger, err := audit.NewDefaultLogger()
			if err == nil {
				var count, legacy int
				var head string
				count, legacy, head, err = logger.Verify(checkpoint)
				if err == nil {
					fmt.Printf("Verified %d linked records. Skipped %d legacy records.\nCheckpoint %s\n", count, legacy, head)
					return
				}
			}
			fmt.Fprintln(os.Stderr, "parry audit:", err)
			os.Exit(exitDenied)
		case "check":
			os.Exit(check(os.Args[2:], os.Stdin, os.Stdout))
		case "mcp":
			if len(os.Args) != 2 {
				fmt.Fprintln(os.Stderr, "usage: parry mcp")
				os.Exit(2)
			}
			if err := serveMCP(os.Stdin, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, "parry mcp:", err)
				os.Exit(1)
			}
			return
		}
	}
	localOnly := flag.Bool("local-only", false, "Limit model requests to loopback and disable HTTP proxies")
	guarded := flag.Bool("guard", false, "Start read-only, require approval for raw writes in :rw and durable audit for every launch")
	readOnly := flag.Bool("read-only", false, "Enforce read-only policy")
	provider := flag.String("provider", "", "AI provider: "+llm.Providers+" or none (PARRY_PROVIDER; default ollama)")
	model := flag.String("model", "", "Model name (PARRY_MODEL)")
	apiBase := flag.String("api-base", "", "Provider API base URL (PARRY_API_BASE)")
	timeoutSec := flag.Int("timeout", 30, "Timeout in seconds for AI-generated commands")
	autoRead := flag.Bool("auto-read", false, "Auto-run READ_ONLY AI commands inside the OS kernel sandbox (disabled without one)")
	prompt := flag.String("p", "", "Non-interactive machine mode: plan this prompt (requires --json)")
	jsonOut := flag.Bool("json", false, "Print one JSON result object for -p")
	showVersion := flag.Bool("version", false, "Print the version and exit")
	dir := flag.String("dir", "", "Start in this directory")
	usePTY := flag.Bool("pty", false, "Run raw [RW] shell commands in a persistent PTY shell (env, aliases and cwd persist)")
	flag.Parse()
	if *showVersion {
		fmt.Println("parry", version)
		return
	}
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if flag.Arg(0) == "init" {
		if flag.NArg() != 1 || len(set) > 1 || len(set) == 1 && !set["local-only"] {
			fmt.Fprintln(os.Stderr, "usage: parry [--local-only] init")
			os.Exit(exitUsage)
		}
		os.Exit(initCommand(*localOnly))
	}
	if (*prompt != "") != *jsonOut {
		fmt.Fprintln(os.Stderr, "-p and --json must be used together")
		os.Exit(exitUsage)
	}
	if *dir != "" {
		if err := enterDir(*dir); err != nil {
			fmt.Fprintln(os.Stderr, "parry: --dir:", tui.Sanitize(err.Error()))
			os.Exit(exitUsage)
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	conf, err := config.Load(cwd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parry: config:", err)
		os.Exit(exitUsage)
	}
	for _, w := range conf.Warnings {
		fmt.Fprintln(os.Stderr, tui.Warn("parry: "+tui.Sanitize(w)))
	}
	opts := resolveSettings(cliFlags{
		provider: *provider, model: *model, apiBase: *apiBase, timeout: *timeoutSec,
		readOnly: *readOnly, autoRead: *autoRead, usePTY: *usePTY, set: set,
	}, conf.User, os.Getenv)
	if opts.usePTY && runtime.GOOS == "windows" {
		fmt.Fprintln(os.Stderr, "parry: --pty is unavailable on Windows")
		os.Exit(exitUsage)
	}
	if *guarded {
		if len(conf.Warnings) > 0 {
			fmt.Fprintln(os.Stderr, "parry: invalid repository policy in guarded mode")
			os.Exit(exitDenied)
		}
		opts.readOnly = true
		conf.Policy = conf.GuardedPolicy()
		if opts.usePTY {
			fmt.Fprintln(os.Stderr, "parry: --guard requires fresh subprocesses. Disable --pty first.")
			os.Exit(exitUsage)
		}
	}
	if opts.timeout <= 0 {
		fmt.Fprintln(os.Stderr, "--timeout must be positive")
		os.Exit(exitUsage)
	}
	cfg := opts.llm.WithDefaults()
	cfg.LocalOnly = cfg.LocalOnly || *localOnly
	if flag.Arg(0) == "preview-context" {
		if *jsonOut || flag.NArg() != 2 || strings.TrimSpace(flag.Arg(1)) == "" {
			fmt.Fprintln(os.Stderr, "usage: parry [flags] preview-context \"prompt\"")
			os.Exit(exitUsage)
		}
		previewSession := session{cwd: cwd, readOnly: opts.readOnly, guarded: *guarded}
		if cfg.Provider == "none" {
			fmt.Fprintln(os.Stderr, core.ErrNoAI)
			os.Exit(exitUsage)
		}
		body, err := llm.PreviewPlan(cfg, redact.Scrub(flag.Arg(1)), previewSession.env())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(exitUsage)
		}
		if _, err = os.Stdout.Write(append(body, '\n')); err != nil {
			os.Exit(exitExecFailed)
		}
		return
	}
	client, ok := connectOrWarn(cfg, *prompt != "", os.Stderr)
	if !ok {
		os.Exit(exitUsage)
	}
	logger, err := audit.NewDefaultLogger()
	if err != nil {
		if *guarded {
			fmt.Fprintln(os.Stderr, "parry: --guard requires a private audit log")
			os.Exit(exitDenied)
		}
		fmt.Fprintln(os.Stderr, "Audit logging unavailable (state-changing commands will be refused):", err)
	}
	// The executor owns the cached startup probe. Use the very same selection
	// for the banner, :ro and mandatory two-phase discovery.
	name, available := exec.SandboxAvailable()
	s := &session{
		guarded: *guarded, loadPolicy: config.Load, cwd: cwd, readOnly: opts.readOnly, timeout: time.Duration(opts.timeout) * time.Second,
		client: client, model: cfg.Model, sandboxName: name, hasSandbox: available,
		localOnly: cfg.LocalOnly, welcome: firstRun(conf.UserPath, set, os.Getenv), foundKey: detectedKey(os.Getenv),
		auditLogger: logger, help: map[string]string{}, lookPath: osexec.LookPath,
		policy: conf.Policy, repoTools: conf.RepoTools, repoConfig: conf.RepoPath,
		gitCWD: cwd,
	}
	// Keep the final runner check on the same policy as the launch gate.
	s.run = func(ctx context.Context, command, dir string, ro bool, timeout time.Duration) exec.Result {
		return s.directories.RunWithPolicy(ctx, command, dir, ro, timeout, os.Stdout, os.Stderr, s.policy)
	}
	s.capture = func(ctx context.Context, command, dir string, ro bool, timeout time.Duration) exec.Result {
		return exec.RunWithPolicy(ctx, command, dir, ro, timeout, io.Discard, io.Discard, s.policy)
	}
	if opts.autoRead {
		s.setAutoRead(true)
	}
	switch {
	case *prompt != "":
		os.Exit(s.machine(*prompt, os.Stdout))
	case flag.Arg(0) == "explain":
		s.explain(strings.Join(flag.Args()[1:], " "))
		return
	}
	s.scanner, s.tty = bufio.NewScanner(os.Stdin), tui.Interactive()
	if closeShell := s.initPowerShell(); closeShell != nil {
		defer closeShell()
	}
	if s.tty {
		s.pick = tui.Pick
	}
	if opts.usePTY {
		s.setPTY(true)
	}
	// Keep the wrapper alive while the terminal clears an idle input line.
	// Child execution and provider calls register their own interrupt handlers.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	go func() {
		for range interrupts {
			fmt.Println()
		}
	}()
	// Index $PATH in the background once the first prompt is up; routing
	// never waits on it (exec.LookPath covers the gap).
	// ponytail: fixed 50 ms delay keeps the scan off startup; trigger it
	// from the first render if startup ever grows past that.
	time.AfterFunc(50*time.Millisecond, router.Warm)
	s.startGitLookup()
	s.printBanner()
	if cfg.LocalOnly {
		fmt.Println(tui.Dim("Model requests restricted to loopback. Child commands have their own network access."))
	}
	s.loop()
	s.setPTY(false) // hang up the persistent shell, if any
}

// printBanner prints one line (version, mode, guard, model). Safety
// trade-offs that are switched on get their own warning line (Rule 6.5).
func (s *session) printBanner() {
	mode := "RW"
	if s.readOnly {
		mode = "RO"
	}
	guard := tui.Warn("AST only, no OS sandbox")
	if s.hasSandbox {
		guard = "AST + " + s.sandboxName
	}
	label := "No AI"
	if s.client != nil {
		label = s.client.Name() + " " + tui.Sanitize(s.model)
	}
	fmt.Printf("%s %s %s %s %s %s\n", tui.Bold(tui.Accent("parry")), tui.Dim(version), tui.Pill(mode),
		guard, tui.Dim("· "+label+" ·"), tui.Dim(":help"))
	if s.welcome {
		fmt.Println("parry is a lightweight native terminal with command safety—not a coding agent. Shell commands work immediately.")
		fmt.Println("For plain-English command help, run :setup to connect a free/low-cost API key (Gemini, OpenRouter, ChatGPT, Claude, DeepSeek, Qwen, NVIDIA, Kimi) or local Ollama—0 GB required.")
		if s.foundKey != "" {
			fmt.Println(tui.Dim("Found " + s.foundKey + " in your environment. Parry uses it only after you choose that provider in :setup."))
		}
	}
	if s.guarded && !s.hasSandbox {
		fmt.Println(tui.Warn("  ! Guard cannot run read-only commands without an OS sandbox. Planning is available."))
	} else if !s.hasSandbox {
		fmt.Println(tui.Warn("  ! OS sandbox unavailable: --auto-read disabled, :ro relies on the AST gate alone"))
	}
	if s.guarded {
		fmt.Println(tui.Warn("  Guard active. Writes require :rw and explicit consent. Each launch requires an audit record."))
	}
	if s.autoRead {
		fmt.Println(tui.Warn("  ! auto-read ON: READ_ONLY AI commands run unprompted in the sandbox; network stays reachable"))
	}
	if s.guarded && s.repoConfig != "" {
		fmt.Println(tui.Dim("  repo policy " + tui.Sanitize(s.repoConfig) + " (protected paths only)"))
	} else if s.repoConfig != "" {
		fmt.Println(tui.Dim(fmt.Sprintf("  repo policy %s (+%d tools at [y/N], never auto-run)", tui.Sanitize(s.repoConfig), len(s.repoTools))))
	}
	if s.ptyMode {
		fmt.Println(tui.Warn("  ! PTY shell: raw [RW] commands share env/aliases; the AST checks the text, not alias expansions"))
	}
	if s.rawPowerShell != nil {
		fmt.Println(tui.Warn("  Raw [RW] commands share PowerShell state. Static checks cannot see function or alias expansions."))
	}
}

// setAutoRead enforces ADR-006: auto-read exists only on top of a working
// kernel sandbox. Warnings go to stderr so machine mode stdout stays JSON.
func (s *session) setAutoRead(on bool) bool {
	if on && !s.hasSandbox {
		fmt.Fprintln(os.Stderr, tui.Warn("[AST-ONLY] --auto-read disabled because the OS kernel sandbox is unavailable."))
		s.autoRead = false
		return false
	}
	s.autoRead = on
	return true
}

// readLine is the single input path. idle marks the main prompt, where
// Ctrl+C clears the line and Ctrl+R searches history.
func (s *session) readLine(prompt string, idle bool) (string, error) {
	if s.tty {
		var line string
		var err error
		if idle {
			line, err = tui.ReadPrompt(s.lineOptions())
		} else {
			line, err = tui.ReadLine(prompt, false, nil)
		}
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, tui.ErrCanceled) {
			return line, err
		}
		fmt.Fprintln(os.Stderr, "parry: interactive input unavailable, using line mode:", err)
		s.tty, s.pick = false, nil
	}
	fmt.Print(prompt)
	if !s.scanner.Scan() {
		return "", io.EOF
	}
	return s.scanner.Text(), nil
}

func (s *session) loop() {
	for {
		s.syncTerminal(runtime.GOOS)
		raw, err := s.readLine(s.prompt(), true)
		if errors.Is(err, io.EOF) {
			fmt.Println()
			return
		}
		line := strings.TrimSpace(raw)
		if err != nil || line == "" {
			continue
		}
		if n := len(s.typed); n == 0 || s.typed[n-1] != line {
			s.typed = append(s.typed, line)
			if len(s.typed) > 500 {
				s.typed = s.typed[1:]
			}
		}
		if line == "exit" || line == ":quit" || line == ":q" {
			return
		}

		decision := router.Classify(line)
		switch decision.Kind {
		case router.RouteBuiltin:
			s.handleBuiltin(decision.Payload)
		case router.RouteShell:
			s.handleShellCommand(line, decision.Payload, "shell", "")
		case router.RouteAI:
			s.handleAIIntent(line, decision.Payload)
		case router.RouteExplain:
			s.explain(decision.Payload)
		}
	}
}

func (s *session) handleBuiltin(cmd string) {
	switch strings.ToLower(cmd) {
	case ":setup":
		if err := s.setupProvider(); err != nil {
			fmt.Println("Setup stopped.", tui.Sanitize(err.Error()))
		}
	case ":plan":
		s.planOnly = true
		fmt.Println("[PLAN] Suggestions only. Use :rw or :ro to resume execution.")
	case ":ro", ":readonly":
		s.readOnly, s.planOnly = true, false
		if s.hasSandbox {
			fmt.Printf("Locked into READ-ONLY mode (AST gate + %s).\n", s.sandboxName)
		} else if s.guarded {
			fmt.Println(tui.Warn("Guard blocks read-only execution without an OS sandbox."))
		} else {
			fmt.Println(tui.Warn("[AST-ONLY] Read-only mode. OS sandbox unavailable, --auto-read disabled."))
		}
	case ":rw", ":readwrite":
		if s.guarded && !s.tty {
			fmt.Println("Guard requires an interactive terminal to enter read/write mode.")
			return
		}
		s.readOnly, s.planOnly = false, false
		if s.guarded {
			fmt.Println(tui.Warn("Guard active in RW. Writes and unknown commands need confirmation."))
		} else {
			fmt.Println(tui.OK("Switched to STANDARD mode. Raw shell commands run directly."))
		}
	case ":autoread":
		if s.autoRead {
			s.setAutoRead(false)
			fmt.Println("Auto-read OFF. Read-only AI commands require approval.")
		} else if s.setAutoRead(true) {
			fmt.Printf("%s READ_ONLY AI commands now run unprompted inside %s. Network access stays available. Mutating commands still ask.\n", tui.Warn("Auto-read ON."), s.sandboxName)
		}
	case ":pty":
		if s.guarded {
			fmt.Println("Persistent shell disabled by --guard.")
			return
		}
		s.togglePTY()
	case ":undo", ":rollback":
		if s.lastRollback == "" {
			fmt.Println("No rollback hint recorded in this session yet.")
			return
		}
		fmt.Printf("%s %s\n", tui.Warn("Last rollback hint:"), redact.Scrub(s.lastRollback))
		s.handleShellCommand(":undo", s.lastRollback, "rollback", "")
	case ":audit":
		if s.auditLogger == nil {
			fmt.Println("Audit logging unavailable.")
			return
		}
		fmt.Printf("Audit log path: %s\n", s.auditLogger.Path)
	case ":help":
		fmt.Println("Builtins:")
		fmt.Println("  :setup        Connect a provider or switch to shell and safety only")
		fmt.Println("  :plan         Suggest and analyze without running commands")
		fmt.Println("  :ro / :rw     Toggle strict Read-Only mode (AST + OS sandbox)")
		fmt.Println("  :autoread     Toggle sandboxed auto-run of READ_ONLY AI commands")
		fmt.Println("  :pty          Toggle the persistent PTY shell for raw [RW] commands")
		fmt.Println("  :undo         Review & run last recorded rollback hint")
		fmt.Println("  :audit        Show local JSONL audit log path")
		fmt.Println("  :quit         Exit parry")
		fmt.Println("Prefixes:")
		fmt.Println("  ? <prompt>    Force natural language AI translation")
		fmt.Println("  ?? <command>  Explain a command without running it (grounded in local --help)")
		fmt.Println("  ! <command>   Force raw shell execution (still checked in :ro mode)")
		fmt.Println("Keys:")
		fmt.Println("  Up / Down     Recall earlier lines (session + approved history); Down returns to your draft")
		fmt.Println("  Tab           Complete files, directories and commands")
		fmt.Println("  Ctrl+R        Fuzzy search approved command history")
		fmt.Println("  Ctrl+C        Clear the line (idle) or cancel planning / a prompt")
		fmt.Println("  Ctrl+D        Exit on an empty line")
	default:
		fmt.Printf("Unknown builtin %q. Type :help for options.\n", cmd)
	}
}

func (s *session) env() llm.EnvContext {
	cwd, history := s.cwd, s.history
	if s.guarded {
		cwd, history = "", nil
	}
	env := llm.CollectEnvContext(cwd, s.readOnly, history)
	if s.planOnly {
		env.SessionMode = "PLAN"
	}
	return env
}

// waitFor runs an LLM call. On a color terminal a spinner shows and the
// Ctrl+C key cancels the context; otherwise SIGINT does.
func (s *session) waitFor(label string, fn func(context.Context) error) error {
	if s.tty && tui.Animated() {
		return tui.Spin(label, fn)
	}
	fmt.Println(tui.Dim(label))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return fn(ctx)
}

// authorize is the one approval path for commands, rollbacks and fixes.
// The model's risk hint never influences a verdict or a prompt. It returns a
// single-use approval bound to cmd, or nil.
func (s *session) authorize(raw, cmd, route, rollback string) (safety.SafetyVerdict, *approval) {
	v := s.analyze(cmd, s.readOnly)
	blocked := v.BlockedInReadOnlyMode || v.ApprovalPolicy == safety.PolicyHardBlock
	askRaw := s.guarded && route == "shell" && (v.RiskTier != safety.RiskReadOnly || slices.ContainsFunc(v.ParsedBinaries, agentNetwork))
	if askRaw || (s.guarded && route != "shell") {
		fmt.Println("Review command", shown(cmd))
	}
	var reviewed *approval
	if (s.guarded || s.planOnly) && v.RiskTier != safety.RiskReadOnly {
		var impact core.Impact
		if blocked || s.planOnly {
			impact = core.Preview(s.cwd, cmd)
			if s.guarded {
				v = impact.ReviewVerdict(v)
			}
		} else {
			// Keep the exact snapshot displayed here through consent.
			reviewed = s.grant(route, cmd, false, v)
			impact = reviewed.Impact()
			v = reviewed.ReviewVerdict(v)
		}
		if err := printImpact(os.Stdout, impact); err != nil {
			if reviewed != nil {
				reviewed.Revoke()
			}
			fmt.Fprintln(os.Stderr, "Preview could not be displayed. Nothing executed.")
			s.logAudit(raw, route+":refused", cmd, v, false, -1, rollback)
			return v, nil
		}
		if impact.Status == core.Unavailable && reviewed != nil {
			reviewed.Revoke()
			fmt.Println("Guard could not verify this preview. Nothing executed.")
			s.logAudit(raw, route+":refused", cmd, v, false, -1, rollback)
			return v, nil
		}
	}
	if askRaw || route != "shell" || blocked || s.planOnly {
		s.printVerdict(v)
	}
	switch {
	case blocked:
		fmt.Printf("└ %s Nothing executed.\n", tui.Alert("[BLOCKED]"))
	case s.planOnly:
		fmt.Println("└ [PLAN] Nothing executed.")
	case s.guarded && s.readOnly && !s.hasSandbox:
		fmt.Println("Guard requires an OS sandbox in read-only mode. Nothing executed.")
	case route == "shell" && !askRaw:
		return v, s.grant(route, cmd, false, v)
	// ADR-006: only planner commands, only READ_ONLY, only with a working
	// kernel sandbox, and the run itself is sandboxed even in [RW]. Fixes
	// and rollbacks always ask (Rule 1.6). The switch is this gate, not the
	// verdict policy: Analyze labels every READ_ONLY command auto_allow.
	case route == "ai" && s.autoRead && s.hasSandbox && s.autoReadOK(v):
		fmt.Printf("└ %s read-only, running in %s\n", tui.OK("[AUTO]"), s.sandboxName)
		return v, s.grant(route, cmd, true, v)
	case s.guarded && !s.tty:
		if reviewed != nil {
			reviewed.Revoke()
		}
		fmt.Println("Guard requires interactive approval. Nothing executed.")
	default:
		// Snapshot before waiting. Changing policy, cwd or a reviewed resource
		// while the prompt is open requires a fresh review.
		a := reviewed
		if a == nil {
			a = s.grant(route, cmd, false, v)
		}
		if s.promptApproval(v, cmd) {
			return v, a
		}
		a.Revoke()
		fmt.Println("Canceled.")
	}
	s.logAudit(raw, route, cmd, v, false, -1, rollback)
	return v, nil
}

// handleShellCommand authorizes and runs cmd, then diagnoses AI failures.
// It reports whether the last executed command exited 0.
func (s *session) handleShellCommand(raw, cmd, route, rollback string) bool {
	if strings.TrimSpace(cmd) == "" {
		return false
	}
	if s.planOnly && route == "shell" {
		fmt.Println("Proposed command:", shown(cmd))
	}
	if s.cwdDeleted(raw, cmd, route) {
		return false
	}
	failed := map[string]bool{}
	for attempts := 0; ; attempts++ {
		v, a := s.authorize(raw, cmd, route, rollback)
		if a == nil {
			return false
		}
		timeout := s.timeout
		if route == "shell" {
			timeout = 0
		}
		res, err := s.execute(a, cmd, timeout, false)
		if err != nil {
			s.refuse(raw, route, cmd, v, err)
			return false
		}
		s.cwd = res.NewCWD
		s.recordHistory(cmd, res.ExitCode)
		s.logRun(raw, route, cmd, v, a, res.ExitCode, rollback)
		if res.TimedOut {
			fmt.Printf("Command timed out after %s.\n", timeout)
		}
		if res.ExitCode == 0 {
			if route == "rollback" {
				s.lastRollback = ""
			}
			if rollback != "" {
				s.lastRollback = rollback
				fmt.Println(tui.Dim("Rollback hint saved (:undo): " + redact.Scrub(rollback)))
			}
			return true
		}
		if route == "shell" {
			// Not a diagnosis: static text, no model call.
			if h := windowsHint(cmd, res, runtime.GOOS, s.lookPath); h != "" {
				fmt.Println(tui.Hint(tui.Sanitize(h)))
			}
		}
		if (route != "ai" && route != "ai_fix") || res.Canceled || res.TimedOut || res.ExitCode == 130 || res.ExitCode == 124 {
			return false
		}
		if attempts >= maxDiagRetries {
			fmt.Printf("Auto-diagnosis limit (%d) reached.\n", maxDiagRetries)
			return false
		}
		fix := s.diagnose(cmd, res, s.readOnly || a.Sandboxed())
		if fix == "" {
			return false
		}
		failed[core.DiagnosisKey(cmd)] = true
		if failed[core.DiagnosisKey(fix)] {
			verdict := s.analyze(fix, s.readOnly)
			s.printVerdict(verdict)
			s.logAudit(raw, "ai_fix", fix, verdict, false, -1, "")
			fmt.Println("Fix skipped. The suggested command already failed.")
			return false
		}
		// A new command must receive its own verdict and explicit approval.
		cmd, route, rollback = fix, "ai_fix", ""
	}
}

// Show a reversible rendering of the same bytes the adapter will send.
// Escape terminal controls and bidi markers before asking for consent.
func diagnosisConsent(req llm.DiagnosisRequest, provider string, out io.Writer, ask func(string) (string, error)) bool {
	msg, err := req.Message()
	if err != nil {
		return false
	}
	if _, err = fmt.Fprintf(out, "Diagnosis with %s. Scrubbed user message (%d bytes, Go-quoted)\n%s\n", tui.Sanitize(provider), len(msg), strconv.QuoteToASCII(msg)); err != nil {
		return false
	}
	ans, err := ask("Send this message for diagnosis? [y/N] ")
	ans = strings.ToLower(strings.TrimSpace(ans))
	return err == nil && (ans == "y" || ans == "yes")
}

func (s *session) approveDiagnosis(req llm.DiagnosisRequest) bool {
	return s.tty && diagnosisConsent(req, s.client.Name(), os.Stdout, func(prompt string) (string, error) {
		return s.readLine(prompt, false)
	}) && s.tty
}

func (s *session) diagnose(cmd string, res exec.Result, sandboxed bool) string {
	fmt.Printf("Command exited with code %d.\n", res.ExitCode)
	// Obvious failures are answered locally, without a model call.
	d, ok := fastDiagnosis(cmd, res, sandboxed, runtime.GOOS, s.lookPath)
	if ok {
		fmt.Println(tui.Dim("Diagnosed locally (no LLM)."))
	} else {
		req := llm.DiagnosisRequest{
			FailedCommand: redact.Scrub(cmd), ExitCode: res.ExitCode, Stdout: redact.Scrub(res.Stdout), Stderr: redact.Scrub(res.Stderr), Env: s.env(),
		}
		if s.guarded && !s.approveDiagnosis(req) {
			fmt.Println("Diagnosis skipped. No failure output sent.")
			return ""
		}
		err := s.waitFor("Diagnosing with "+s.model+"...", func(ctx context.Context) error {
			var err error
			d, err = s.client.DiagnoseError(ctx, req)
			return err
		})
		if err != nil {
			fmt.Println("Diagnosis failed:", err)
			return ""
		}
	}
	// Model text is untrusted: strip control sequences before display.
	lines := []string{
		tui.Bold("Root Cause ("+tui.Sanitize(d.ErrorCategory)+"):") + " " + tui.Sanitize(d.RootCause),
		tui.Wrap("Explanation: " + tui.Sanitize(d.PlainExplanation)),
	}
	for _, note := range d.FixDiffNotes {
		lines = append(lines, "  • "+tui.Sanitize(note))
	}
	if !d.IsAutoFixable || d.SuggestedFixCommand == nil {
		for _, step := range d.ManualNextSteps {
			lines = append(lines, "  • "+tui.Sanitize(step))
		}
		lines = append(lines, tui.Hint("No automatic fix. Nothing was run; follow the steps above."))
		fmt.Print(tui.Card(safety.RiskMutating, lines...))
		return ""
	}
	fix := strings.TrimSpace(*d.SuggestedFixCommand)
	if fix != "" {
		lines = append(lines, "", tui.Bold("Suggested Fix:")+" "+shown(fix),
			tui.Hint("The fix gets its own safety check and approval below; it never runs automatically."))
	}
	fmt.Print(tui.Card(safety.RiskMutating, lines...))
	return fix
}

// preview never downgrades discovery to an unsandboxed subprocess. A failed
// or empty preview must not advance to a potentially unrelated mutation.
func (s *session) preview(raw string, discovery *string) (string, bool) {
	if discovery == nil || strings.TrimSpace(*discovery) == "" {
		fmt.Println("Blocked. Missing discovery command.")
		return "", false
	}
	cmd := strings.TrimSpace(*discovery)
	v := s.analyze(cmd, true)
	fmt.Printf("%s %s\n", tui.Bold("Phase 1 — Read-only preview (sandboxed):"), shown(cmd))
	s.printVerdict(v)
	switch {
	case v.RiskTier != safety.RiskReadOnly || v.ApprovalPolicy == safety.PolicyHardBlock:
		fmt.Println("Blocked. Discovery must be strictly read-only.")
	case !s.guarded && !s.discoveryOK(v):
	case s.guarded && cmd != dockerStats:
		fmt.Println("Guard requires a supported discovery template.")
	case s.planOnly:
		fmt.Println("[PLAN] Preview skipped.")
	case !s.hasSandbox:
		fmt.Println("[AST-ONLY] Blocked. Discovery requires an OS sandbox.")
	default:
		a := s.grant("ai_discovery", cmd, true, v)
		if s.guarded && (!s.tty || !s.promptApproval(v, cmd)) {
			fmt.Println("Discovery requires interactive consent.")
			s.logAudit(raw, "ai_discovery", cmd, v, false, -1, "")
			return "", false
		}
		// Guarded discovery must not stream unvalidated terminal bytes.
		res, err := s.execute(a, cmd, s.timeout, s.guarded)
		if err != nil {
			s.refuse(raw, "ai_discovery", cmd, v, err)
			return "", false
		}
		s.logRun(raw, "ai_discovery", cmd, v, a, res.ExitCode, "")
		if res.ExitCode != 0 || res.TimedOut || res.Canceled {
			fmt.Println("Discovery failed. No changes made.")
			return "", false
		}
		if len(res.Stdout) >= maxDiscoveryBytes || (s.guarded && res.Stderr != "") {
			fmt.Println("Discovery incomplete or ambiguous. No changes made.")
			return "", false
		}
		if strings.TrimSpace(res.Stdout) == "" {
			fmt.Println("No targets found. No changes made.")
			return "", false
		}
		return res.Stdout, true
	}
	s.logAudit(raw, "ai_discovery", cmd, v, false, -1, "")
	return "", s.planOnly
}

// chooseTargets returns raw, validated container IDs. The picker returns
// only row indexes; quoting and assembly happen in assemble.
func (s *session) chooseTargets(intent, rows string) ([]string, error) {
	if s.pick == nil {
		return dockerTargets(intent, rows)
	}
	targets, limit, err := dockerRows(intent, rows)
	if err != nil {
		return nil, err
	}
	labels := make([]string, len(targets))
	pre := make([]bool, len(targets))
	for i, t := range targets {
		labels[i], pre[i] = t.Row, t.Over
	}
	header := "Select targets for: docker stop"
	if limit != "" {
		header += " (preselected: " + limit + ")"
	}
	picked, err := s.pick(header, labels, pre)
	if err != nil {
		return nil, err
	}
	var ids []string
	seen := make(map[int]bool)
	for _, i := range picked {
		if i < 0 || i >= len(targets) || seen[i] {
			return nil, errors.New("invalid or duplicate picker selection")
		}
		seen[i] = true
		ids = append(ids, targets[i].ID)
	}
	if len(ids) == 0 {
		return nil, errors.New("no targets selected")
	}
	return ids, nil
}

func (s *session) handleAIIntent(raw, intent string) {
	if s.client == nil {
		fmt.Println(core.ErrNoAI)
		return
	}
	var plan llm.CommandPlan
	err := s.waitFor("Planning with "+s.model+"...", func(ctx context.Context) error {
		var err error
		plan, err = s.client.PlanCommand(ctx, redact.Scrub(intent), s.env())
		return err
	})
	if err != nil {
		fmt.Printf("%s %v\n", tui.Alert("Planner error:"), err)
		return
	}
	if plan.NeedsClarification {
		question := "Please clarify your request."
		if plan.ClarificationQuestion != nil && *plan.ClarificationQuestion != "" {
			question = tui.Sanitize(*plan.ClarificationQuestion)
		}
		fmt.Print(tui.Card(safety.RiskReadOnly, "Clarification needed: "+question))
		return
	}
	if plan.Command == nil || strings.TrimSpace(*plan.Command) == "" {
		fmt.Println("No command generated.")
		return
	}
	cmd := strings.TrimSpace(*plan.Command)
	// Treat the reserved placeholder as a literal argument, never as shell
	// redirection. The final assembled action goes through authorize again.
	dockerTemplate := cmd == "docker stop <targets>" || cmd == stopTemplate
	if dockerTemplate {
		cmd = stopTemplate
	}
	initial := s.analyze(cmd, s.readOnly)
	if initial.ApprovalPolicy == safety.PolicyHardBlock && !s.planOnly {
		s.authorize(raw, cmd, "ai", "")
		return
	}
	canResolve := dockerTemplate && plan.IsTwoPhase && plan.DiscoveryCommand != nil && strings.TrimSpace(*plan.DiscoveryCommand) == dockerStats
	if !s.planOnly && (strings.Contains(cmd, placeholder) || (s.guarded && plan.IsTwoPhase)) && !canResolve {
		fmt.Println("Blocked. The proposed targets cannot be resolved safely.")
		s.logAudit(raw, "ai", cmd, initial, false, -1, "")
		return
	}
	var verifyIDs []string // set once a two-phase target set is assembled
	if plan.IsTwoPhase {
		rows, ok := s.preview(raw, plan.DiscoveryCommand)
		if !ok {
			return
		}
		if cmd == strings.TrimSpace(*plan.DiscoveryCommand) {
			fmt.Println("Blocked. The planner repeated discovery instead of proposing a final action.")
			return
		}
		if dockerTemplate && !s.planOnly {
			deadline := s.clock().Add(core.ApprovalTTL)
			ids, err := s.chooseTargets(intent, rows)
			if err == nil && !s.clock().Before(deadline) {
				err = errors.New("discovery expired, refresh the preview")
			}
			verifyIDs = ids
			var stop, start string
			if err == nil {
				stop, err = assemble(stopTemplate, ids)
			}
			if err == nil {
				start, err = assemble(startTemplate, ids)
			}
			if err != nil {
				fmt.Println("Stopped:", err)
				s.logAudit(raw, "ai_targets", cmd, initial, false, -1, "")
				return
			}
			cmd = stop
			plan.Tokens = []llm.CommandToken{
				{Token: "docker", Role: "binary", Explanation: "Manage Docker resources"},
				{Token: "stop", Role: "subcommand", Explanation: "Stop the listed containers"},
				{Token: strings.TrimPrefix(stop, "docker stop "), Role: "argument", Explanation: "Use the selected container IDs"},
			}
			plan.RollbackHint = &start
		}
	}
	rollback := ""
	if plan.RollbackHint != nil {
		rollback = strings.TrimSpace(*plan.RollbackHint)
	}
	// The proposal card. Model-written prose is sanitized; the command is
	// printed verbatim on its own line so it copies cleanly, and is judged
	// by safety.Analyze in authorize, never by its rendering.
	lines := []string{tui.Bold("Proposed:") + " " + shown(cmd)}
	if plan.Summary != "" {
		lines = append(lines, tui.Wrap("Model summary:  "+tui.Sanitize(plan.Summary)))
	}
	if rollback != "" {
		lines = append(lines, tui.Dim("Rollback: "+shown(rollback)+"  (saved to :undo on success)"))
	}
	if len(plan.Tokens) > 0 {
		lines = append(lines, "")
		for _, tok := range plan.Tokens {
			lines = append(lines, fmt.Sprintf("  %s %s %s",
				tui.Bold(fmt.Sprintf("%-14s", tui.Sanitize(tok.Token))),
				tui.Dim(fmt.Sprintf("%-12s", "("+tui.Sanitize(tok.Role)+")")),
				tui.Sanitize(tok.Explanation)))
		}
	}
	if plan.DryRunCommand != nil && *plan.DryRunCommand != "" {
		lines = append(lines, tui.Dim("Model dry-run omitted. Only local preview rules can supply a hint."))
	}
	fmt.Print(tui.Card(s.analyze(cmd, s.readOnly).RiskTier, lines...))
	if s.handleShellCommand(raw, cmd, "ai", rollback) && len(verifyIDs) > 0 {
		s.verify(raw, strings.TrimSpace(*plan.DiscoveryCommand), verifyIDs)
	}
}

// shown renders a command for display. One carrying control or format
// characters is Go-quoted, so escape sequences can never hide part of what
// would run.
func shown(cmd string) string {
	if cmd != tui.Sanitize(cmd) {
		return fmt.Sprintf("%q", cmd)
	}
	return cmd
}

func (s *session) printVerdict(v safety.SafetyVerdict) {
	head := fmt.Sprintf("%s policy=%s", tui.Badge(v.RiskTier), v.ApprovalPolicy)
	if len(v.DetectedHazards) > 0 {
		head += fmt.Sprintf(" · hazards=%v", v.DetectedHazards)
	}
	if s.hasSandbox && s.readOnly {
		head += " · sandbox=" + s.sandboxName
	}
	lines := []string{head}
	for _, r := range v.Reasons {
		lines = append(lines, tui.Dim("  ! "+tui.Sanitize(r)))
	}
	fmt.Print(tui.Card(v.RiskTier, lines...))
}

func (s *session) promptApproval(v safety.SafetyVerdict, cmd string) bool {
	if s.guarded && !s.tty {
		return false
	}
	var prompt string
	switch v.ApprovalPolicy {
	case safety.PolicyAutoAllow:
		if s.guarded {
			prompt = "Approve read-only command? [y/N]: "
			break
		}
		fmt.Println(tui.Hint("│ Enter/y run · n skip · Ctrl+C cancel"))
		prompt = "Run read-only command? [Y/n]: "
	case safety.PolicyConfirmYN:
		fmt.Println(tui.Hint("│ y run · Enter/n skip · Ctrl+C cancel"))
		prompt = "Approve mutating command? [y/N]: "
	case safety.PolicyTypeConfirm:
		// Print the full command with fmt (the terminal soft-wraps it); a
		// long prompt line would be clipped by the inline renderer.
		fmt.Printf("%s Type %s to run %q\n", tui.Alert("DESTRUCTIVE/ESCALATED:"), tui.Bold("CONFIRM"), cmd)
		fmt.Println(tui.Hint("│ exact uppercase CONFIRM runs · anything else or Ctrl+C cancels"))
		prompt = "Type CONFIRM: "
	default:
		return false
	}
	// Ctrl+C and EOF always deny, even where an empty answer means yes.
	ans, err := s.readLine("└ "+prompt, false)
	if err != nil {
		return false
	}
	if s.guarded && !s.tty {
		return false
	}
	if v.ApprovalPolicy == safety.PolicyTypeConfirm {
		return ans == "CONFIRM"
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	if !s.guarded && v.ApprovalPolicy == safety.PolicyAutoAllow {
		return ans == "" || ans == "y" || ans == "yes"
	}
	return ans == "y" || ans == "yes"
}

func (s *session) recordHistory(cmd string, exitCode int) {
	s.history = append(s.history, llm.HistorySnapshot{
		Command:  redact.Scrub(cmd),
		ExitCode: exitCode,
	})
	if len(s.history) > 5 {
		s.history = s.history[len(s.history)-5:]
	}
}

func (s *session) logAudit(rawInput, route, cmd string, verdict safety.SafetyVerdict, approved bool, exitCode int, rollback string) {
	s.logEntry(audit.Entry{UserInput: rawInput, Route: route, Command: cmd, Verdict: verdict, Approved: approved, ExitCode: exitCode, RollbackHint: rollback})
}

// logRun records an executed command with the approval that authorized it.
func (s *session) logRun(rawInput, route, cmd string, verdict safety.SafetyVerdict, a *approval, exitCode int, rollback string) {
	s.logEntry(audit.Entry{UserInput: rawInput, Route: route, Command: cmd, Verdict: verdict, Approved: true, ExitCode: exitCode, RollbackHint: rollback, ApprovalID: a.ID(), PolicyDigest: a.PolicyDigest()})
}

func (s *session) logEntry(e audit.Entry) {
	if s.auditLogger == nil {
		return
	}
	if err := s.auditLogger.Log(e); err != nil {
		fmt.Fprintln(os.Stderr, "Unable to append audit entry:", err)
	}
}

// enterDir implements --dir: the path must exist and be a directory.
func enterDir(dir string) error {
	if fi, err := os.Stat(dir); err != nil {
		return err
	} else if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return os.Chdir(dir)
}

// connectOrWarn keeps the shell usable when AI setup is broken: a missing,
// unreadable or corrupt credential (or any other provider error) disables
// AI with a warning instead of exiting before the prompt. Machine mode (-p)
// exists only to plan, so it still fails.
func connectOrWarn(cfg llm.Config, machine bool, stderr io.Writer) (llm.Connector, bool) {
	client, err := core.Connect(cfg)
	if err == nil {
		return client, true
	}
	if machine {
		_, _ = fmt.Fprintln(stderr, err)
		return nil, false
	}
	_, _ = fmt.Fprintln(stderr, tui.Warn("AI unavailable: "+tui.Sanitize(redact.Scrub(err.Error()))+". Shell works normally; run :setup to fix."))
	return nil, true
}

// auditRepair quarantines a torn final line, then verifies what remains.
func auditRepair(stdout, stderr io.Writer) int {
	logger, err := audit.NewDefaultLogger()
	var moved string
	if err == nil {
		moved, err = logger.Repair(time.Now())
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "parry audit:", err)
		return exitDenied
	}
	if moved == "" {
		_, _ = fmt.Fprintln(stdout, "Audit log ends with a complete record. Nothing to repair.")
	} else {
		_, _ = fmt.Fprintf(stdout, "Moved an incomplete final record to %s.\n", moved)
	}
	count, legacy, head, err := logger.Verify("")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "parry audit:", err)
		return exitDenied
	}
	_, _ = fmt.Fprintf(stdout, "Verified %d linked records. Skipped %d legacy records.\nCheckpoint %s\n", count, legacy, head)
	return 0
}

// cwdDeleted handles a working directory removed under the session. Every
// launch is bound to the directory, so nothing else can run until the user
// leaves it: cd, pushd and popd still work (they need no shell and change
// only Parry's own directory), anything else gets a clear hint.
func (s *session) cwdDeleted(raw, cmd, route string) bool {
	if _, err := os.Stat(s.cwd); err == nil || !errors.Is(err, os.ErrNotExist) {
		return false
	}
	v := safety.AnalyzeNative(cmd, false, s.policy)
	if v.ApprovalPolicy != safety.PolicyHardBlock && !s.planOnly {
		if res, ok := s.directories.ChangeDirectory(cmd, s.cwd, os.Stdout, os.Stderr); ok {
			s.cwd = res.NewCWD
			s.recordHistory(cmd, res.ExitCode)
			s.logEntry(audit.Entry{UserInput: raw, Route: route, Command: cmd, Verdict: v, Approved: true, ExitCode: res.ExitCode, Decision: "deleted_cwd_change"})
			return true
		}
	}
	fmt.Println(tui.Warn("Current directory no longer exists: " + tui.Sanitize(s.cwd) + ". Run cd ~ or cd <path>."))
	return true
}
