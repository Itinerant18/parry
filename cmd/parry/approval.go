package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/tui"
)

type approval = core.Approval

func (s *session) gate() core.Gate {
	return core.Gate{Guarded: s.guarded, CWD: s.cwd, ReadOnly: s.readOnly, HasSandbox: s.hasSandbox, Policy: s.policy, Logger: s.auditLogger}
}

func (s *session) grant(route, cmd string, sandboxed bool, v safety.SafetyVerdict) *approval {
	return s.gate().Bind(route, cmd, sandboxed, v, s.clock())
}

func (s *session) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// execute consumes a and launches cmd. quiet captures output without
// streaming it. Every launch, including discovery, verification and help
// probes, goes through here.
func (s *session) execute(a *approval, cmd string, timeout time.Duration, quiet bool) (exec.Result, error) {
	if s.planOnly {
		a.Revoke()
		return exec.Result{}, errors.New("plan mode cannot execute commands")
	}
	if err := s.refreshPolicy(); err != nil {
		a.Revoke()
		return exec.Result{}, err
	}
	v, err := s.gate().Consume(a, cmd, s.clock())
	if err != nil {
		return exec.Result{}, err
	}
	sandboxed := s.readOnly || a.Sandboxed()
	run := s.run
	if quiet {
		if s.capture == nil {
			return exec.Result{}, errors.New("capture unavailable")
		}
		run = s.capture
	}
	if s.usePowerShell(a, quiet) {
		res := s.rawPowerShell(context.Background(), cmd, s.cwd, timeout)
		if res.Canceled || res.TimedOut {
			fmt.Println(tui.Warn("PowerShell stopped. The next raw command starts a new session."))
		} else if res.SessionEnded {
			fmt.Println(tui.Dim("PowerShell session restarted; shell variables reset."))
		}
		return res, nil
	}
	if s.usePTY(a, v) {
		res := s.pty(context.Background(), cmd, s.cwd, timeout)
		if s.tty {
			// The PTY job cannot read this terminal. Anything typed meanwhile
			// (an answer to a prompt it showed, a password) must not become
			// the next command line, the planner input or an audit entry.
			tui.DrainInput()
		}
		return res, nil
	}
	return run(context.Background(), cmd, s.cwd, sandboxed, timeout), nil
}

// Never let session functions or aliases affect an approved AI command,
// a probe, a guarded run or an interactive console handoff.
func (s *session) usePowerShell(a *approval, quiet bool) bool {
	return s.rawPowerShell != nil && !quiet && !s.guarded && !s.readOnly &&
		a.Route() == "shell" && !a.Sandboxed() && !exec.WantsTTY(a.Command())
}

// refuse reports a consumption failure. It is never silent: the command did
// not run and the audit log records why.
func (s *session) refuse(raw, route, cmd string, v safety.SafetyVerdict, err error) {
	fmt.Printf("Not executed: %v.\n", err)
	s.logAudit(raw, route+":refused", cmd, v, false, -1, "")
}

// networkClients can send data off the machine. The kernel sandbox keeps the
// network reachable and the AST rates a static GET or DNS lookup READ_ONLY,
// so auto-read never runs them unprompted: they fall back to [Y/n].
var networkClients = map[string]bool{
	"curl": true, "wget": true, "http": true, "https": true, "xh": true, "aria2c": true,
	"dig": true, "nslookup": true, "host": true, "drill": true, "ping": true, "ping6": true,
	"traceroute": true, "tracepath": true, "mtr": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "telnet": true, "ftp": true, "sftp": true, "scp": true, "ssh": true,
	"rsync": true, "whois": true, "openssl": true,
	// git is subcommand-sensitive: fetch, pull, push and ls-remote are
	// already MUTATING or worse, so READ_ONLY git (status, log, diff) stays local.
}

// autoRunnable reports whether a READ_ONLY verdict may run without a prompt.
func (s *session) autoRunnable(v safety.SafetyVerdict) (bool, string) {
	if v.RiskTier != safety.RiskReadOnly {
		return false, "only READ_ONLY commands may run without approval"
	}
	// A tool rated read-only by a repository's .parry.yaml is that
	// repository's claim, not the user's: it always asks.
	for _, b := range v.ParsedBinaries {
		if slices.Contains(s.repoTools, b) {
			return false, b + " is rated read-only only by .parry.yaml, so auto-read asks first"
		}
	}
	for _, b := range v.ParsedBinaries {
		if networkClients[b] || (s.guarded && agentNetwork(b)) {
			return false, b + " can reach the network, so auto-read asks first"
		}
	}
	return true, ""
}

// autoReadOK prints why an otherwise eligible command still asks.
func (s *session) autoReadOK(v safety.SafetyVerdict) bool {
	ok, why := s.autoRunnable(v)
	if !ok && v.RiskTier == safety.RiskReadOnly {
		fmt.Println(tui.Dim("[AUTO] skipped: " + why + "."))
	}
	return ok
}

// Refresh only policy. The configured provider, model and credentials belong
// to the session and cannot be changed by entering another repository.
func (s *session) refreshPolicy() error {
	if s.loadPolicy == nil {
		return nil
	}
	cfg, err := s.loadPolicy(s.cwd)
	if err != nil || (s.guarded && len(cfg.Warnings) > 0) {
		return errors.New("cannot load safety policy for this directory")
	}
	s.policy, s.repoTools, s.repoConfig = cfg.Policy, cfg.RepoTools, cfg.RepoPath
	if s.guarded {
		s.policy = cfg.GuardedPolicy()
	}
	return nil
}

// analyze is safety.Analyze with the configured policy (user plus repo
// additions). The policy can only lift unknown binaries and add protected
// paths; see safety.Policy.
func (s *session) analyze(cmd string, readOnly bool) safety.SafetyVerdict {
	if err := s.refreshPolicy(); err != nil {
		return safety.SafetyVerdict{RiskTier: safety.RiskUnknownEscalated, ApprovalPolicy: safety.PolicyHardBlock, Reasons: []string{err.Error()}}
	}
	return safety.AnalyzeNative(cmd, readOnly, s.policy)
}

// discoveryOK applies the auto-run gate to Phase 1, which runs without a
// prompt: no network clients and no tools trusted only by .parry.yaml.
func (s *session) discoveryOK(v safety.SafetyVerdict) bool {
	ok, why := s.autoRunnable(v)
	if !ok {
		fmt.Println("Blocked. Discovery runs unprompted, and " + why + ".")
	}
	return ok
}
