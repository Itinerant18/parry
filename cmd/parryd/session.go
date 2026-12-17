//go:build unix

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/llm"
	"github.com/Itinerant18/parry/internal/redact"
	"github.com/Itinerant18/parry/internal/router"
	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/targets"
)

// One serial session per accepted connection. Nothing from a client is
// trusted as a verdict, a cwd, a provider choice or a completed execution.
type session struct {
	*server
	cwd, mode      string
	directories    exec.DirectoryState
	pending        *core.Approval
	history        []llm.HistorySnapshot
	intent         string
	rows           []targets.Target
	rowDeadline    time.Time
	failed         *llm.DiagnosisRequest
	attempts       int
	failedCommands map[string]bool
}

func (s *session) env() llm.EnvContext {
	env := llm.CollectEnvContext(s.cwd, s.mode == "ro", s.history)
	if s.mode == "plan" {
		env.SessionMode = "PLAN"
	}
	return env
}

func (s *session) gate() (core.Gate, error) {
	// A cd can cross a policy boundary. Re-read at review and again at launch.
	cfg, err := config.Load(s.cwd)
	if len(cfg.Warnings) > 0 {
		return core.Gate{}, fmt.Errorf("invalid repository policy")
	}
	return core.Gate{Guarded: true, CWD: s.cwd, ReadOnly: s.mode == "ro", HasSandbox: s.available, Policy: cfg.GuardedPolicy(), Logger: s.logger}, err
}

func (s *session) reset() {
	s.intent = ""
	s.rows = nil
	s.pending = nil
	s.failed = nil
	s.attempts = 0
	s.failedCommands = nil
}

func (s *session) call(ctx context.Context, w *wire, id json.RawMessage, method string, p object) (any, *rpcError) {
	switch method {
	case "session.route":
		input := p.String("input")
		if len(p) != 1 || strings.TrimSpace(input) == "" {
			return nil, invalidParams
		}
		d := router.Classify(input)
		return map[string]any{"kind": d.Kind, "payload": redact.Scrub(d.Payload), "cwd": redact.Scrub(s.cwd), "mode": s.mode}, nil
	case "session.set_mode":
		mode := p.String("mode")
		if len(p) != 1 || (mode != "ro" && mode != "rw" && mode != "plan") {
			return nil, invalidParams
		}
		if s.lockRO && mode == "rw" {
			return nil, denied
		}
		s.reset()
		s.mode = mode
		return map[string]any{"mode": mode, "sandbox": s.sandbox, "sandbox_available": s.available, "cwd": redact.Scrub(s.cwd)}, nil
	case "safety.analyze":
		if len(p) != 1 {
			return nil, invalidParams
		}
		if ids, ok := p["targets"]; ok {
			return s.selectTargets(ids)
		}
		cmd := p.String("command")
		if strings.TrimSpace(cmd) == "" {
			return nil, invalidParams
		}
		s.reset()
		return s.review(cmd, "shell")
	case "planner.plan":
		prompt := p.String("prompt")
		if len(p) != 1 || strings.TrimSpace(prompt) == "" {
			return nil, invalidParams
		}
		s.reset()
		return s.plan(ctx, redact.Scrub(prompt))
	case "diagnose.error":
		if len(p) != 0 {
			return nil, invalidParams
		}
		return s.diagnose(ctx)
	case "exec.run":
		return s.run(ctx, w, id, p)
	default:
		return nil, &rpcError{-32601, "Method not found"}
	}
}

type review struct {
	Impact       *core.Impact         `json:"impact,omitempty"`
	Command      string               `json:"command"`
	Verdict      safety.SafetyVerdict `json:"verdict"`
	Mode         string               `json:"mode"`
	CWD          string               `json:"cwd"`
	Sandbox      string               `json:"sandbox"`
	Sandboxed    bool                 `json:"sandboxed"`
	ApprovalID   string               `json:"approval_id,omitempty"`
	Confirmation string               `json:"confirmation,omitempty"`
	Reason       string               `json:"reason,omitempty"`
}

func confirmation(v safety.SafetyVerdict) string {
	if v.ApprovalPolicy == safety.PolicyTypeConfirm {
		return "CONFIRM"
	}
	return "yes"
}

func (s *session) review(cmd, route string) (*review, *rpcError) {
	s.pending = nil
	gate, err := s.gate()
	if err != nil {
		return nil, &rpcError{-32002, "Cannot load safety policy"}
	}
	sandboxed := gate.ReadOnly || route == "ai_discovery"
	v := safety.AnalyzeWithPolicy(cmd, sandboxed, gate.Policy)
	r := &review{Command: redact.Scrub(cmd), Verdict: v, Mode: s.mode, CWD: redact.Scrub(s.cwd), Sandbox: s.sandbox, Sandboxed: sandboxed && s.available}
	if r.Command != cmd {
		// Parsed words and reasons can repeat secret-bearing substrings.
		r.Verdict.ParsedBinaries, r.Verdict.Reasons = nil, nil
	}
	switch {
	case v.ApprovalPolicy == safety.PolicyHardBlock || v.BlockedInReadOnlyMode:
		r.Reason = "blocked by safety policy"
	case s.mode == "plan":
		if cmd == r.Command && len(cmd) <= 16<<10 && v.RiskTier != safety.RiskReadOnly {
			impact := core.Preview(s.cwd, cmd)
			r.Verdict = impact.ReviewVerdict(v)
			r.Impact = &impact
		}
		r.Reason = "suggestions only"
	case sandboxed && !s.available:
		r.Reason = "kernel sandbox unavailable"
	case exec.IsInteractive(cmd):
		r.Reason = "interactive commands require the CLI"
	case strings.TrimSpace(cmd) == "" || len(cmd) > 16<<10 || cmd != r.Command || strings.ContainsFunc(cmd, func(ch rune) bool {
		return unicode.Is(unicode.Cf, ch) || (unicode.IsControl(ch) && ch != '\n' && ch != '\t')
	}):
		r.Reason = "cannot present the exact command for approval"
	default:
		s.pending = gate.Bind(route, cmd, sandboxed, v, time.Now())
		impact := s.pending.Impact()
		if impact.Status != "" {
			r.Impact = &impact
		}
		if impact.Status == core.Unavailable {
			s.pending.Revoke()
			s.pending = nil
			r.Reason = impact.Reason
			break
		}
		r.Verdict = s.pending.ReviewVerdict(v)
		r.ApprovalID = s.pending.ID()
		r.Confirmation = confirmation(r.Verdict)
		return r, nil
	}
	s.record(route, cmd, "", v, false, -1)
	return r, nil
}

func (s *session) plan(ctx context.Context, prompt string) (any, *rpcError) {
	if s.client == nil {
		return nil, &rpcError{-32003, core.ErrNoAI.Error()}
	}
	s.intent = prompt
	plan, err := s.client.PlanCommand(ctx, prompt, s.env())
	if err != nil {
		return nil, &rpcError{-32003, redact.Scrub(err.Error())}
	}
	plan.DryRunCommand = nil // untrusted model hints have no preview authority
	result := map[string]any{"plan": plan}
	if plan.NeedsClarification {
		return result, nil
	}
	if plan.Command == nil {
		return nil, invalidParams
	}
	cmd, route := *plan.Command, "ai"
	if !plan.IsTwoPhase && strings.Contains(cmd, targets.Placeholder) {
		return nil, &rpcError{-32001, "Unresolved target placeholder"}
	}
	if plan.IsTwoPhase {
		// Only the same closed Docker template understood by internal/targets
		// can produce a discovery approval or bind IDs to a subsequent mutation.
		if plan.DiscoveryCommand == nil || strings.TrimSpace(*plan.DiscoveryCommand) != targets.DockerStats ||
			(cmd != "docker stop <targets>" && cmd != targets.StopTemplate) {
			return nil, &rpcError{-32001, "Unsupported discovery or target template"}
		}
		cmd, route = targets.DockerStats, "ai_discovery"
	}
	r, e := s.review(cmd, route)
	result["review"] = r
	return result, e
}

func (s *session) selectTargets(raw json.RawMessage) (any, *rpcError) {
	if len(s.rows) > 0 && !time.Now().Before(s.rowDeadline) {
		s.rows = nil
		return nil, &rpcError{-32005, "Discovery expired, refresh the preview"}
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil || len(ids) == 0 || len(ids) > len(s.rows) {
		return nil, invalidParams
	}
	known := map[string]bool{}
	for _, row := range s.rows {
		known[row.ID] = true
	}
	for _, id := range ids {
		if !known[id] {
			return nil, invalidParams
		}
		delete(known, id)
	}
	cmd, err := targets.Assemble(targets.StopTemplate, ids)
	if err != nil {
		return nil, invalidParams
	}
	s.rows = nil
	return s.review(cmd, "ai")
}

func (s *session) diagnose(ctx context.Context) (any, *rpcError) {
	if s.client == nil || s.failed == nil || s.attempts >= 2 {
		return nil, &rpcError{-32004, "No eligible failed AI command"}
	}
	req := *s.failed
	s.failed = nil
	s.attempts++
	d, err := s.client.DiagnoseError(ctx, req)
	if err != nil {
		return nil, &rpcError{-32003, redact.Scrub(err.Error())}
	}
	result := map[string]any{"diagnosis": d}
	if d.IsAutoFixable && d.SuggestedFixCommand != nil {
		cmd := strings.TrimSpace(*d.SuggestedFixCommand)
		if cmd != "" && !s.failedCommands[core.DiagnosisKey(cmd)] {
			r, e := s.review(cmd, "ai_fix")
			result["review"] = r
			return result, e
		}
	}
	return result, nil
}

func (s *session) record(route, cmd, id string, v safety.SafetyVerdict, approved bool, exit int) {
	s.appendRecord(audit.Entry{Route: route, Command: cmd, Verdict: v, Approved: approved, ApprovalID: id, ExitCode: exit})
}

func (s *session) recordRun(a *core.Approval, v safety.SafetyVerdict, exit int) {
	s.appendRecord(audit.Entry{Route: a.Route(), Command: a.Command(), Verdict: v, Approved: true, ApprovalID: a.ID(), PolicyDigest: a.PolicyDigest(), ExitCode: exit})
}

func (s *session) appendRecord(entry audit.Entry) {
	input := entry.Command
	if s.intent != "" {
		input = s.intent
	}
	entry.UserInput = input
	err := s.logger.Log(entry)
	if err != nil { // The launch intent has already been synced for approved executions.
		// Do not expose filesystem errors or request data to clients.
		fmt.Fprintln(os.Stderr, "parryd: could not append audit outcome")
	}
}

func (s *session) run(ctx context.Context, w *wire, id json.RawMessage, p object) (any, *rpcError) {
	a := s.pending
	s.pending = nil
	cmd := p.String("command")
	if len(p) != 3 || cmd == "" || p.String("approval_id") == "" || p.String("confirmation") == "" {
		return nil, invalidParams
	}
	if a == nil || a.ID() != p.String("approval_id") || s.mode == "plan" {
		return nil, denied
	}
	gate, err := s.gate()
	if err != nil {
		return nil, &rpcError{-32002, "Cannot load safety policy"}
	}
	v := safety.AnalyzeWithPolicy(cmd, gate.ReadOnly || a.Sandboxed(), gate.Policy)
	v = a.ReviewVerdict(v)
	if cmd != a.Command() || p.String("confirmation") != confirmation(v) {
		s.record(a.Route()+":refused", cmd, a.ID(), v, false, -1)
		return nil, denied
	}
	if _, err = gate.Consume(a, cmd, time.Now()); err != nil {
		s.record(a.Route()+":refused", cmd, a.ID(), v, false, -1)
		return nil, &rpcError{-32001, redact.Scrub(err.Error())}
	}
	out := &stream{wire: w, id: id, method: "exec.stdout"}
	errOut := &stream{wire: w, id: id, method: "exec.stderr"}
	var stdout, stderr io.Writer = out, errOut
	if a.Route() == "ai_discovery" {
		stdout, stderr = io.Discard, io.Discard
	}
	res := s.directories.RunWithPolicy(ctx, cmd, s.cwd, a.Sandboxed(), s.timeout, stdout, stderr, gate.Policy)
	s.recordRun(a, v, res.ExitCode)
	if out.flush() != nil || errOut.flush() != nil {
		return nil, &rpcError{-32603, "Stream closed"}
	}
	s.cwd = res.NewCWD
	s.history = append(s.history, llm.HistorySnapshot{Command: redact.Scrub(cmd), ExitCode: res.ExitCode})
	s.history = s.history[max(0, len(s.history)-5):]
	result := map[string]any{"exit_code": res.ExitCode, "cwd": redact.Scrub(s.cwd), "canceled": res.Canceled, "timed_out": res.TimedOut}
	if a.Route() == "ai_discovery" && res.ExitCode == 0 {
		if res.TimedOut || res.Canceled || res.Stderr != "" {
			return nil, &rpcError{-32005, "Incomplete discovery output"}
		}
		rows, _, err := targets.DockerRows(s.intent, res.Stdout)
		if err != nil {
			return nil, &rpcError{-32005, "Invalid or truncated discovery output"}
		}
		s.rows = rows
		s.rowDeadline = time.Now().Add(core.ApprovalTTL)
		items := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			items = append(items, map[string]any{"id": row.ID, "row": redact.Scrub(row.Row), "over": row.Over})
		}
		result["targets"] = items
	}
	if (a.Route() == "ai" || a.Route() == "ai_fix") && s.attempts < 2 && res.ExitCode != 0 && res.ExitCode != 124 && res.ExitCode != 130 && !res.Canceled && !res.TimedOut {
		if s.failedCommands == nil {
			s.failedCommands = map[string]bool{}
		}
		s.failedCommands[core.DiagnosisKey(cmd)] = true
		s.failed = &llm.DiagnosisRequest{FailedCommand: cmd, ExitCode: res.ExitCode, Stdout: redact.Scrub(res.Stdout), Stderr: redact.Scrub(res.Stderr), Env: s.env()}
	}
	result["can_diagnose"] = s.failed != nil
	return result, nil
}
