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
	"syscall"
	"time"

	"github.com/user/parry/internal/audit"
	"github.com/user/parry/internal/exec"
	"github.com/user/parry/internal/llm"
	"github.com/user/parry/internal/redact"
	"github.com/user/parry/internal/router"
	"github.com/user/parry/internal/safety"
)

const (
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
	cwd          string
	readOnly     bool
	timeout      time.Duration
	client       *llm.Client
	auditLogger  *audit.Logger
	history      []llm.HistorySnapshot
	scanner      *bufio.Scanner
	lastRollback string
}

func main() {
	readOnly := flag.Bool("read-only", false, "Lock session to strict read-only mode (AST + OS sandbox)")
	model := flag.String("model", "", "Model name (default: PARRY_MODEL or qwen2.5-coder:7b)")
	apiBase := flag.String("api-base", "", "OpenAI-compatible API base URL (default: http://localhost:11434/v1)")
	timeoutSec := flag.Int("timeout", 30, "Timeout in seconds for AI-generated commands")
	flag.Parse()

	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	auditLog, _ := audit.NewDefaultLogger()

	s := &session{
		cwd:         cwd,
		readOnly:    *readOnly,
		timeout:     time.Duration(*timeoutSec) * time.Second,
		client:      llm.NewClient(*apiBase, "", *model),
		auditLogger: auditLog,
		scanner:     bufio.NewScanner(os.Stdin),
	}

	// Prevent Ctrl+C from killing the REPL when idle.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT)
	go func() {
		for range sigCh {
			fmt.Println()
		}
	}()

	s.printBanner()
	s.loop()
}

func (s *session) printBanner() {
	sbName, hasSB := exec.SandboxAvailable()
	sbStatus := "AST only"
	if hasSB {
		sbStatus = "AST + " + sbName
	}
	fmt.Printf("%s%sparry%s — lightweight AI shell wrapper %s(model: %s | guardrails: %s)%s\n",
		cBold, cCyan, cReset, cDim, s.client.Model, sbStatus, cReset)
	fmt.Printf("%sType shell commands or plain English. Prefixes: ? (AI), ! (shell), :ro/:rw (mode), :help%s\n\n", cDim, cReset)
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
	fmt.Printf("%s %s%s%s %s❯%s ", modeTag, cBold, dir, cReset, cCyan, cReset)
}

func (s *session) handleBuiltin(cmd string) {
	switch strings.ToLower(cmd) {
	case ":ro", ":readonly":
		s.readOnly = true
		sbName, hasSB := exec.SandboxAvailable()
		if hasSB {
			fmt.Printf("%sLocked into READ-ONLY mode (AST gate + %s).%s\n", cBlue, sbName, cReset)
		} else {
			fmt.Printf("%sLocked into READ-ONLY mode (AST gate active; OS sandbox unavailable).%s\n", cYellow, cReset)
		}
	case ":rw", ":readwrite":
		s.readOnly = false
		fmt.Printf("%sSwitched to STANDARD mode (mutating/destructive commands require approval).%s\n", cGreen, cReset)
	case ":undo", ":rollback":
		if s.lastRollback == "" {
			fmt.Println("No rollback hint recorded in this session yet.")
			return
		}
		fmt.Printf("%sLast rollback hint:%s %s\n", cYellow, cReset, s.lastRollback)
		s.handleShellCommand(":undo", s.lastRollback, "rollback", "")
	case ":audit":
		if s.auditLogger == nil {
			fmt.Println("Audit logging unavailable.")
			return
		}
		fmt.Printf("Audit log path: %s\n", s.auditLogger.Path)
	case ":help":
		fmt.Println("Builtins:")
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

func (s *session) handleShellCommand(rawInput, cmd, route, rollbackHint string) {
	verdict := safety.Analyze(cmd, s.readOnly)
	if verdict.BlockedInReadOnlyMode || verdict.ApprovalPolicy == safety.PolicyHardBlock {
		s.printVerdict(verdict)
		fmt.Printf("%sBlocked:%s %s\n", cRed, cReset, strings.Join(verdict.Reasons, "; "))
		s.logAudit(rawInput, route, cmd, verdict, false, -1, rollbackHint)
		return
	}

	// Raw shell commands typed directly by the user run immediately in RW mode;
	// AI/rollback commands always go through approval for non-read-only tiers.
	if route != "shell" {
		s.printVerdict(verdict)
		if !s.promptApproval(verdict, cmd) {
			fmt.Printf("%sCanceled.%s\n", cDim, cReset)
			s.logAudit(rawInput, route, cmd, verdict, false, -1, rollbackHint)
			return
		}
	}

	timeout := time.Duration(0)
	if route != "shell" {
		timeout = s.timeout
	}

	res := exec.Run(context.Background(), cmd, s.cwd, s.readOnly, timeout)
	s.cwd = res.NewCWD
	s.recordHistory(cmd, res.ExitCode)
	s.logAudit(rawInput, route, cmd, verdict, true, res.ExitCode, rollbackHint)

	if rollbackHint != "" && res.ExitCode == 0 {
		s.lastRollback = rollbackHint
		fmt.Printf("%sRollback hint saved (:undo): %s%s\n", cDim, rollbackHint, cReset)
	}

	if res.TimedOut {
		fmt.Printf("%sCommand timed out after %s.%s\n", cYellow, s.timeout, cReset)
		return
	}
	if res.ExitCode != 0 && !res.Canceled && route != "shell" {
		s.runAutoDiagnosis(rawInput, cmd, res, 1)
	}
}

func (s *session) handleAIIntent(rawInput, intent string) {
	fmt.Printf("%sPlanning with %s...%s\n", cDim, s.client.Model, cReset)
	env := llm.CollectEnvContext(s.cwd, s.readOnly, s.history)
	plan, err := s.client.PlanCommand(context.Background(), intent, env)
	if err != nil {
		fmt.Printf("%sPlanner error:%s %v\n", cRed, cReset, err)
		fmt.Printf("%sTip: ensure Ollama is running (`ollama serve`) or set PARRY_API_BASE / PARRY_API_KEY.%s\n", cDim, cReset)
		return
	}

	if plan.NeedsClarification {
		q := "Could you clarify what targets you want to affect?"
		if plan.ClarificationQuestion != nil && *plan.ClarificationQuestion != "" {
			q = *plan.ClarificationQuestion
		}
		fmt.Printf("%sClarification needed:%s %s\n", cYellow, cReset, q)
		return
	}

	// Two-phase Blast-Radius Preview: run read-only discovery step first!
	if plan.IsTwoPhase && plan.DiscoveryCommand != nil && strings.TrimSpace(*plan.DiscoveryCommand) != "" {
		discCmd := strings.TrimSpace(*plan.DiscoveryCommand)
		discVerdict := safety.Analyze(discCmd, true) // enforce read-only for discovery
		fmt.Printf("\n%s%sPhase 1 — Read-Only Preview:%s %s\n", cBold, cBlue, cReset, discCmd)
		if discVerdict.BlockedInReadOnlyMode {
			fmt.Printf("%sSkipping preview: discovery command was not strictly read-only (%v).%s\n",
				cYellow, discVerdict.Reasons, cReset)
		} else {
			res := exec.Run(context.Background(), discCmd, s.cwd, true, s.timeout)
			s.logAudit(rawInput, "ai_discovery", discCmd, discVerdict, true, res.ExitCode, "")
			fmt.Println()
		}
	}

	if plan.Command == nil || strings.TrimSpace(*plan.Command) == "" {
		fmt.Println("No command generated.")
		return
	}

	cmd := strings.TrimSpace(*plan.Command)
	fmt.Printf("%s%sProposed Command:%s %s\n", cBold, cCyan, cReset, cmd)
	if plan.Summary != "" {
		fmt.Printf("%sSummary:%s %s\n", cDim, cReset, plan.Summary)
	}
	s.printTokenTable(plan.Tokens)

	if plan.DryRunCommand != nil && strings.TrimSpace(*plan.DryRunCommand) != "" {
		fmt.Printf("%sDry-run option:%s %s\n", cDim, cReset, *plan.DryRunCommand)
	}

	rollback := ""
	if plan.RollbackHint != nil {
		rollback = strings.TrimSpace(*plan.RollbackHint)
	}

	s.handleShellCommand(rawInput, cmd, "ai", rollback)
}

func (s *session) runAutoDiagnosis(rawInput, failedCmd string, res exec.Result, attempt int) {
	if attempt > maxDiagRetries {
		fmt.Printf("%sAuto-diagnosis limit (%d) reached.%s\n", cDim, maxDiagRetries, cReset)
		return
	}
	fmt.Printf("\n%sCommand exited with code %d. Diagnosing...%s\n", cYellow, res.ExitCode, cReset)
	env := llm.CollectEnvContext(s.cwd, s.readOnly, s.history)
	diag, err := s.client.DiagnoseError(
		context.Background(),
		failedCmd,
		res.ExitCode,
		redact.Scrub(res.Stdout),
		redact.Scrub(res.Stderr),
		env,
	)
	if err != nil {
		fmt.Printf("%sDiagnosis error:%s %v\n", cRed, cReset, err)
		return
	}

	fmt.Printf("%sRoot Cause (%s):%s %s\n", cYellow, diag.ErrorCategory, cReset, diag.RootCause)
	fmt.Printf("%sExplanation:%s %s\n", cDim, cReset, diag.PlainExplanation)
	for _, note := range diag.FixDiffNotes {
		fmt.Printf("  • %s\n", note)
	}

	if !diag.IsAutoFixable || diag.SuggestedFixCommand == nil || strings.TrimSpace(*diag.SuggestedFixCommand) == "" {
		if len(diag.ManualNextSteps) > 0 {
			fmt.Printf("%sNext steps:%s\n", cBold, cReset)
			for _, step := range diag.ManualNextSteps {
				fmt.Printf("  - %s\n", step)
			}
		}
		return
	}

	fixCmd := strings.TrimSpace(*diag.SuggestedFixCommand)
	fmt.Printf("\n%s%sSuggested Fix:%s %s\n", cBold, cCyan, cReset, fixCmd)

	// CRITICAL: Every auto-diagnosed fix still passes through the deterministic AST Safety Gate.
	verdict := safety.Analyze(fixCmd, s.readOnly)
	s.printVerdict(verdict)
	if verdict.BlockedInReadOnlyMode || verdict.ApprovalPolicy == safety.PolicyHardBlock {
		fmt.Printf("%sFix blocked by safety policy:%s %s\n", cRed, cReset, strings.Join(verdict.Reasons, "; "))
		s.logAudit(rawInput, "ai_fix", fixCmd, verdict, false, -1, "")
		return
	}
	if !s.promptApproval(verdict, fixCmd) {
		fmt.Printf("%sFix skipped.%s\n", cDim, cReset)
		s.logAudit(rawInput, "ai_fix", fixCmd, verdict, false, -1, "")
		return
	}

	fixRes := exec.Run(context.Background(), fixCmd, s.cwd, s.readOnly, s.timeout)
	s.cwd = fixRes.NewCWD
	s.recordHistory(fixCmd, fixRes.ExitCode)
	s.logAudit(rawInput, "ai_fix", fixCmd, verdict, true, fixRes.ExitCode, "")

	if fixRes.ExitCode != 0 && !fixRes.Canceled {
		s.runAutoDiagnosis(rawInput, fixCmd, fixRes, attempt+1)
	}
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
		return strings.TrimSpace(s.scanner.Text()) == "CONFIRM"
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
	_ = s.auditLogger.Log(audit.Entry{
		UserInput:    rawInput,
		Route:        route,
		Command:      cmd,
		Verdict:      verdict,
		Approved:     approved,
		ExitCode:     exitCode,
		RollbackHint: rollback,
	})
}
