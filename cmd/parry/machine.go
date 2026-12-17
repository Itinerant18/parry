package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/redact"
	"github.com/Itinerant18/parry/internal/safety"
)

// Machine-mode exit codes. They avoid the shell's 124/126/127/130.
const (
	exitOK            = 0
	exitUsage         = 2
	exitDenied        = 3
	exitNeedsApproval = 4
	exitExecFailed    = 5
	exitPlannerError  = 6
)

type machineResult struct {
	Command        string          `json:"command"`
	Explanation    string          `json:"explanation"`
	RiskTier       safety.RiskTier `json:"risk_tier"`
	ApprovalPolicy string          `json:"approval_policy"`
	// Decision is executed, execution_failed, denied, needs_approval,
	// needs_clarification or planner_error.
	Decision string   `json:"decision"`
	ExitCode *int     `json:"exit_code"` // child exit code; null when nothing ran
	Reason   string   `json:"reason,omitempty"`
	Hazards  []string `json:"hazards,omitempty"`
	Stdout   string   `json:"stdout,omitempty"` // bounded 16 KiB tails, secret-scrubbed
	Stderr   string   `json:"stderr,omitempty"`
}

// machine plans one prompt and prints exactly one JSON object to out. It
// never reads stdin, so no piped input can approve anything. It executes
// only READ_ONLY, single-phase, non-interactive commands, and only with
// --auto-read on top of a working kernel sandbox; everything else fails
// closed as denied or needs_approval.
func (s *session) machine(prompt string, out io.Writer) int {
	r, code := s.machineDecide(prompt)
	r.Command = redact.Scrub(r.Command)
	r.Explanation = redact.Scrub(r.Explanation)
	r.Reason = redact.Scrub(r.Reason)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, "parry: writing JSON:", err)
		return exitExecFailed
	}
	return code
}

func (s *session) machineDecide(prompt string) (machineResult, int) {
	r := machineResult{Decision: "planner_error"}
	if s.client == nil {
		r.Reason = core.ErrNoAI.Error()
		return r, exitPlannerError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	plan, err := s.client.PlanCommand(ctx, redact.Scrub(prompt), s.env())
	if err != nil {
		r.Reason = err.Error()
		return r, exitPlannerError
	}
	r.Explanation = plan.Summary
	if plan.NeedsClarification {
		r.Decision, r.Reason = "needs_clarification", "Please clarify your request."
		if plan.ClarificationQuestion != nil && *plan.ClarificationQuestion != "" {
			r.Reason = *plan.ClarificationQuestion
		}
		return r, exitNeedsApproval
	}
	if plan.Command == nil || strings.TrimSpace(*plan.Command) == "" {
		r.Reason = "no command generated"
		return r, exitPlannerError
	}
	cmd := strings.TrimSpace(*plan.Command)
	v := s.analyze(cmd, s.readOnly)
	r.Command, r.RiskTier, r.Hazards = cmd, v.RiskTier, v.DetectedHazards
	r.ApprovalPolicy = string(v.ApprovalPolicy)
	if v.RiskTier == safety.RiskReadOnly {
		// Interactive mode asks [Y/n] for READ_ONLY; report that unless this
		// run actually auto-allows it below.
		r.ApprovalPolicy = string(safety.PolicyConfirmYN)
	}
	r.Decision = "needs_approval"
	switch {
	case v.BlockedInReadOnlyMode || v.ApprovalPolicy == safety.PolicyHardBlock:
		r.Decision, r.ApprovalPolicy = "denied", string(safety.PolicyHardBlock)
		r.Reason = "blocked by safety policy"
		if len(v.Reasons) > 0 {
			r.Reason = v.Reasons[0]
		}
		s.logAudit(prompt, "json", cmd, v, false, -1, "")
		return r, exitDenied
	case plan.IsTwoPhase || strings.Contains(cmd, placeholder):
		r.Reason = "two-phase plans need the interactive target picker"
	case !s.machineAutoRunnable(v, &r):
	case !s.autoRead:
		r.Reason = "pass --auto-read (with a working OS kernel sandbox) to run READ_ONLY commands"
	case exec.WantsTTY(cmd):
		r.Reason = "interactive programs need a terminal"
	default:
		a := s.grant("json", cmd, true, v)
		res, err := s.execute(a, cmd, s.timeout, true)
		if err != nil {
			r.Decision, r.Reason = "denied", err.Error()
			s.logAudit(prompt, "json:refused", cmd, v, false, -1, "")
			return r, exitDenied
		}
		s.logRun(prompt, "json", cmd, v, a, res.ExitCode, "")
		r.ApprovalPolicy = string(safety.PolicyAutoAllow)
		// Machine output is often piped into logs or other tools: scrub it
		// like anything else leaving the process.
		r.ExitCode, r.Stdout, r.Stderr = &res.ExitCode, redact.Scrub(res.Stdout), redact.Scrub(res.Stderr)
		if res.ExitCode == 0 {
			r.Decision = "executed"
			return r, exitOK
		}
		r.Decision = "execution_failed"
		if res.TimedOut {
			r.Reason = "timed out"
		}
		return r, exitExecFailed
	}
	s.logAudit(prompt, "json", cmd, v, false, -1, "")
	return r, exitNeedsApproval
}

func (s *session) machineAutoRunnable(v safety.SafetyVerdict, r *machineResult) bool {
	ok, why := s.autoRunnable(v)
	if !ok {
		r.Reason = why
	}
	return ok
}
