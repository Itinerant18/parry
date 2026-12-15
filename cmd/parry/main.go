package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/user/parry/internal/audit"
	"github.com/user/parry/internal/exec"
	"github.com/user/parry/internal/llm"
	"github.com/user/parry/internal/redact"
	"github.com/user/parry/internal/router"
	"github.com/user/parry/internal/safety"
)

var (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cDim    = "\033[2m"
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cBlue   = "\033[34m"
	cCyan   = "\033[36m"
)

const maxDiagRetries = 2

type session struct {
	cwd                string
	readOnly, planOnly bool
	timeout            time.Duration
	client             llm.Connector
	model              string
	sandboxName        string
	hasSandbox         bool
	run                func(context.Context, string, string, bool, time.Duration) exec.Result
	auditLogger        *audit.Logger
	history            []llm.HistorySnapshot
	scanner            *bufio.Scanner
	lastRollback       string
}

func main() {
	readOnly := flag.Bool("read-only", false, "Enforce read-only policy")
	provider := flag.String("provider", "", "AI provider: ollama (default) or openai")
	model := flag.String("model", "", "Model name (PARRY_MODEL)")
	apiBase := flag.String("api-base", "", "Ollama server or OpenAI-compatible API base (PARRY_API_BASE)")
	timeoutSec := flag.Int("timeout", 30, "Timeout in seconds for AI-generated commands")
	flag.Parse()
	if *timeoutSec <= 0 {
		fmt.Fprintln(os.Stderr, "--timeout must be positive")
		os.Exit(2)
	}
	cfg := llm.Config{Provider: *provider, BaseURL: *apiBase, Model: *model}.WithDefaults()
	client, err := llm.NewConnector(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	logger, err := audit.NewDefaultLogger()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Audit logging unavailable:", err)
	}
	if _, off := os.LookupEnv("NO_COLOR"); off || os.Getenv("TERM") == "dumb" {
		cReset, cBold, cDim, cRed, cGreen, cYellow, cBlue, cCyan = "", "", "", "", "", "", "", ""
	}
	// The executor owns the cached startup probe. Use the very same selection
	// for the banner, :ro and mandatory two-phase discovery.
	name, available := exec.SandboxAvailable()
	s := &session{
		cwd: cwd, readOnly: *readOnly, timeout: time.Duration(*timeoutSec) * time.Second,
		client: client, model: cfg.Model, sandboxName: name, hasSandbox: available, run: exec.Run,
		auditLogger: logger, scanner: bufio.NewScanner(os.Stdin),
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
	s.printBanner()
	s.loop()
}

func (s *session) printBanner() {
	guard := "[AST-ONLY] OS sandbox unavailable, --auto-read disabled"
	if s.hasSandbox {
		guard = "AST + " + s.sandboxName
	}
	fmt.Printf("%s%sparry%s — %s · %s · %s\n", cBold, cCyan, cReset, s.client.Name(), s.model, guard)
	fmt.Println("Type shell commands or plain English. ? AI, ! shell, :plan suggestions, :ro/:rw mode, :help")
}

func (s *session) loop() {
	for {
		s.printPrompt()
		if !s.scanner.Scan() {
			fmt.Println()
			return
		}
		line := strings.TrimSpace(s.scanner.Text())
		if line == "" {
			continue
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
		}
	}
}

func (s *session) printPrompt() {
	dir := filepath.Base(s.cwd)
	modeTag := cGreen + "[RW]" + cReset
	if s.readOnly {
		modeTag = cBlue + "[RO]" + cReset
	}
	if s.planOnly {
		modeTag = cCyan + "[PLAN]" + cReset
	}
	fmt.Printf("%s %s%s%s %s❯%s ", modeTag, cBold, dir, cReset, cCyan, cReset)
}

func (s *session) handleBuiltin(cmd string) {
	switch strings.ToLower(cmd) {
	case ":plan":
		s.planOnly = true
		fmt.Println("[PLAN] Suggestions only. Use :rw or :ro to resume execution.")
	case ":ro", ":readonly":
		s.readOnly, s.planOnly = true, false
		if s.hasSandbox {
			fmt.Printf("%sLocked into READ-ONLY mode (AST gate + %s).%s\n", cBlue, s.sandboxName, cReset)
		} else {
			fmt.Printf("%s[AST-ONLY] Read-only mode. OS sandbox unavailable, --auto-read disabled.%s\n", cYellow, cReset)
		}
	case ":rw", ":readwrite":
		s.readOnly, s.planOnly = false, false
		fmt.Printf("%sSwitched to STANDARD mode. Raw shell commands run directly.%s\n", cGreen, cReset)
	case ":undo", ":rollback":
		if s.lastRollback == "" {
			fmt.Println("No rollback hint recorded in this session yet.")
			return
		}
		fmt.Printf("%sLast rollback hint:%s %s\n", cYellow, cReset, redact.Scrub(s.lastRollback))
		s.handleShellCommand(":undo", s.lastRollback, "rollback", "")
	case ":audit":
		if s.auditLogger == nil {
			fmt.Println("Audit logging unavailable.")
			return
		}
		fmt.Printf("Audit log path: %s\n", s.auditLogger.Path)
	case ":help":
		fmt.Println("Builtins:")
		fmt.Println("  :plan         Suggest and analyze without running commands")
		fmt.Println("  :ro / :rw     Toggle strict Read-Only mode (AST + OS sandbox)")
		fmt.Println("  :undo         Review & run last recorded rollback hint")
		fmt.Println("  :audit        Show local JSONL audit log path")
		fmt.Println("  :quit         Exit parry")
		fmt.Println("Prefixes:")
		fmt.Println("  ? <prompt>    Force natural language AI translation")
		fmt.Println("  ! <command>   Force raw shell execution (still checked in :ro mode)")
	default:
		fmt.Printf("Unknown builtin %q. Type :help for options.\n", cmd)
	}
}

func (s *session) env() llm.EnvContext {
	env := llm.CollectEnvContext(s.cwd, s.readOnly, s.history)
	if s.planOnly {
		env.SessionMode = "PLAN"
	}
	return env
}

// authorize is the one approval path for commands, rollbacks and fixes.
// The model's risk hint never influences a verdict or a prompt.
func (s *session) authorize(raw, cmd, route, rollback string) (safety.SafetyVerdict, bool) {
	v := safety.Analyze(cmd, s.readOnly)
	blocked := v.BlockedInReadOnlyMode || v.ApprovalPolicy == safety.PolicyHardBlock
	if route != "shell" || blocked || s.planOnly {
		s.printVerdict(v)
	}
	switch {
	case blocked:
		fmt.Printf("%s[BLOCKED]%s Nothing executed.\n", cRed, cReset)
	case s.planOnly:
		fmt.Println("[PLAN] Nothing executed.")
	case route == "shell" || s.promptApproval(v, cmd):
		return v, true
	default:
		fmt.Println("Canceled.")
	}
	s.logAudit(raw, route, cmd, v, false, -1, rollback)
	return v, false
}

func (s *session) handleShellCommand(raw, cmd, route, rollback string) {
	if strings.TrimSpace(cmd) == "" {
		return
	}
	if s.planOnly && route == "shell" {
		fmt.Println("Proposed command:", cmd)
	}
	for attempts := 0; ; attempts++ {
		v, approved := s.authorize(raw, cmd, route, rollback)
		if !approved {
			return
		}
		timeout := s.timeout
		if route == "shell" {
			timeout = 0
		}
		res := s.run(context.Background(), cmd, s.cwd, s.readOnly, timeout)
		s.cwd = res.NewCWD
		s.recordHistory(cmd, res.ExitCode)
		s.logAudit(raw, route, cmd, v, true, res.ExitCode, rollback)
		if res.TimedOut {
			fmt.Printf("Command timed out after %s.\n", timeout)
		}
		if res.ExitCode == 0 {
			if route == "rollback" {
				s.lastRollback = ""
			}
			if rollback != "" {
				s.lastRollback = rollback
				fmt.Printf("%sRollback hint saved (:undo): %s%s\n", cDim, redact.Scrub(rollback), cReset)
			}
			return
		}
		if (route != "ai" && route != "ai_fix") || res.Canceled || res.TimedOut || res.ExitCode == 130 || res.ExitCode == 124 {
			return
		}
		if attempts >= maxDiagRetries {
			fmt.Printf("Auto-diagnosis limit (%d) reached.\n", maxDiagRetries)
			return
		}
		fix := s.diagnose(cmd, res)
		if fix == "" {
			return
		}
		if fix == strings.TrimSpace(cmd) {
			verdict := safety.Analyze(fix, s.readOnly)
			s.printVerdict(verdict)
			s.logAudit(raw, "ai_fix", fix, verdict, false, -1, "")
			fmt.Println("Fix skipped. The suggested command already failed.")
			return
		}
		// A new command must receive its own verdict and explicit approval.
		cmd, route, rollback = fix, "ai_fix", ""
	}
}

func (s *session) diagnose(cmd string, res exec.Result) string {
	fmt.Printf("Command exited with code %d. Diagnosing...\n", res.ExitCode)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	d, err := s.client.DiagnoseError(ctx, llm.DiagnosisRequest{
		FailedCommand: redact.Scrub(cmd), ExitCode: res.ExitCode, Stdout: redact.Scrub(res.Stdout), Stderr: redact.Scrub(res.Stderr), Env: s.env(),
	})
	if err != nil {
		fmt.Println("Diagnosis failed:", err)
		return ""
	}
	fmt.Printf("Root cause (%s): %s\nExplanation: %s\n", d.ErrorCategory, d.RootCause, d.PlainExplanation)
	for _, note := range d.FixDiffNotes {
		fmt.Println("  •", note)
	}
	if !d.IsAutoFixable || d.SuggestedFixCommand == nil {
		for _, step := range d.ManualNextSteps {
			fmt.Println("  •", step)
		}
		return ""
	}
	fix := strings.TrimSpace(*d.SuggestedFixCommand)
	if fix != "" {
		fmt.Printf("%sSuggested fix:%s %s\n", cBold, cReset, fix)
	}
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
	v := safety.Analyze(cmd, true)
	fmt.Printf("%sPhase 1 — Read-only preview:%s %s\n", cBlue, cReset, cmd)
	s.printVerdict(v)
	switch {
	case v.RiskTier != safety.RiskReadOnly || v.ApprovalPolicy == safety.PolicyHardBlock:
		fmt.Println("Blocked. Discovery must be strictly read-only.")
	case s.planOnly:
		fmt.Println("[PLAN] Preview skipped.")
	case !s.hasSandbox:
		fmt.Println("[AST-ONLY] Blocked. Discovery requires an OS sandbox.")
	default:
		res := s.run(context.Background(), cmd, s.cwd, true, s.timeout)
		s.logAudit(raw, "ai_discovery", cmd, v, true, res.ExitCode, "")
		if res.ExitCode != 0 || res.TimedOut || res.Canceled {
			fmt.Println("Discovery failed. No changes made.")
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

func (s *session) handleAIIntent(raw, intent string) {
	fmt.Printf("%sPlanning with %s...%s\n", cDim, s.model, cReset)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	plan, err := s.client.PlanCommand(ctx, redact.Scrub(intent), s.env())
	stop()
	if err != nil {
		fmt.Printf("%sPlanner error:%s %v\n", cRed, cReset, err)
		return
	}
	if plan.NeedsClarification {
		question := "Please clarify your request."
		if plan.ClarificationQuestion != nil && *plan.ClarificationQuestion != "" {
			question = *plan.ClarificationQuestion
		}
		fmt.Println("Clarification needed:", question)
		return
	}
	if plan.Command == nil || strings.TrimSpace(*plan.Command) == "" {
		fmt.Println("No command generated.")
		return
	}
	cmd := strings.TrimSpace(*plan.Command)
	// Treat the reserved placeholder as a literal argument, never as shell
	// redirection. The final assembled action goes through authorize again.
	dockerTemplate := cmd == "docker stop <targets>" || cmd == "docker stop '<targets>'"
	if dockerTemplate {
		cmd = "docker stop '<targets>'"
	}
	initial := safety.Analyze(cmd, s.readOnly)
	if initial.ApprovalPolicy == safety.PolicyHardBlock && !s.planOnly {
		s.authorize(raw, cmd, "ai", "")
		return
	}
	canResolve := dockerTemplate && plan.IsTwoPhase && plan.DiscoveryCommand != nil && strings.TrimSpace(*plan.DiscoveryCommand) == dockerStats
	if !s.planOnly && strings.Contains(cmd, "<targets>") && !canResolve {
		fmt.Println("Blocked. The proposed targets cannot be resolved safely.")
		s.logAudit(raw, "ai", cmd, initial, false, -1, "")
		return
	}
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
			ids, err := dockerTargets(intent, rows)
			if err != nil {
				fmt.Println("Stopped:", err)
				return
			}
			cmd = "docker stop " + ids
			plan.Tokens = []llm.CommandToken{
				{Token: "docker", Role: "binary", Explanation: "Manage Docker resources"},
				{Token: "stop", Role: "subcommand", Explanation: "Stop the listed containers"},
				{Token: ids, Role: "argument", Explanation: "Use IDs matching the memory threshold"},
			}
			rollback := "docker start " + ids
			plan.RollbackHint = &rollback
		}
	}
	fmt.Printf("%s%sProposed command:%s %s\n", cBold, cCyan, cReset, cmd)
	if plan.Summary != "" {
		fmt.Println("Summary:", plan.Summary)
	}
	s.printTokenTable(plan.Tokens)
	if plan.DryRunCommand != nil && *plan.DryRunCommand != "" {
		fmt.Println("Dry-run option:", *plan.DryRunCommand)
	}
	rollback := ""
	if plan.RollbackHint != nil {
		rollback = strings.TrimSpace(*plan.RollbackHint)
	}
	s.handleShellCommand(raw, cmd, "ai", rollback)
}

func (s *session) printTokenTable(tokens []llm.CommandToken) {
	if len(tokens) == 0 {
		return
	}
	fmt.Printf("%sFlag & Token Breakdown:%s\n", cDim, cReset)
	for _, tok := range tokens {
		fmt.Printf("  %-18s %-11s %s\n", cBold+tok.Token+cReset, cDim+"("+tok.Role+")"+cReset, tok.Explanation)
	}
}

func (s *session) printVerdict(v safety.SafetyVerdict) {
	color := cGreen
	switch v.RiskTier {
	case safety.RiskMutating:
		color = cYellow
	case safety.RiskDestructive, safety.RiskUnknownEscalated:
		color = cRed
	}
	fmt.Printf("%s[%s]%s policy=%s", color+cBold, v.RiskTier, cReset, v.ApprovalPolicy)
	if len(v.DetectedHazards) > 0 {
		fmt.Printf(" hazards=%v", v.DetectedHazards)
	}
	fmt.Println()
	for _, r := range v.Reasons {
		fmt.Printf("  %s! %s%s\n", cDim, r, cReset)
	}
}

func (s *session) promptApproval(v safety.SafetyVerdict, cmd string) bool {
	switch v.ApprovalPolicy {
	case safety.PolicyAutoAllow:
		fmt.Printf("Run read-only command? [Y/n]: ")
		if !s.scanner.Scan() {
			return false
		}
		ans := strings.ToLower(strings.TrimSpace(s.scanner.Text()))
		return ans == "" || ans == "y" || ans == "yes"
	case safety.PolicyConfirmYN:
		fmt.Printf("Approve mutating command? [y/N]: ")
		if !s.scanner.Scan() {
			return false
		}
		ans := strings.ToLower(strings.TrimSpace(s.scanner.Text()))
		return ans == "y" || ans == "yes"
	case safety.PolicyTypeConfirm:
		fmt.Printf("%sDESTRUCTIVE/ESCALATED:%s Type %sCONFIRM%s to run %q: ", cRed+cBold, cReset, cBold, cReset, cmd)
		if !s.scanner.Scan() {
			return false
		}
		return s.scanner.Text() == "CONFIRM"
	default:
		return false
	}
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
	if s.auditLogger == nil {
		return
	}
	if err := s.auditLogger.Log(audit.Entry{
		UserInput:    rawInput,
		Route:        route,
		Command:      cmd,
		Verdict:      verdict,
		Approved:     approved,
		ExitCode:     exitCode,
		RollbackHint: rollback,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "Unable to append audit entry:", err)
	}
}
