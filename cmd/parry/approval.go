package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/tui"
)

// approvalTTL bounds how long a granted approval stays usable. Approval and
// launch happen back to back, so anything older is stale by definition.
const approvalTTL = 60 * time.Second

// approval binds one decision to the exact command it was made for. It is
// consumed atomically by execute, the only path to a child process, so an
// approval can never run a modified, relocated or replayed command.
type approval struct {
	id        string
	route     string
	cmd       string
	cwd       string
	mode      bool // session read-only mode when granted
	sandboxed bool // run inside the kernel read-only sandbox
	tier      safety.RiskTier
	policy    safety.ApprovalPolicy
	expires   time.Time
	used      atomic.Bool
}

var (
	errNoApproval       = errors.New("no approval")
	errApprovalUsed     = errors.New("approval already used")
	errApprovalExpired  = errors.New("approval expired")
	errApprovalBinding  = errors.New("approval does not match this command, directory or mode")
	errVerdictChanged   = errors.New("safety verdict changed since approval")
	errAuditUnavailable = errors.New("audit log unavailable, refusing to run a state-changing command unlogged")
)

func newApprovalID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // crypto/rand never fails on supported platforms
	return hex.EncodeToString(b)
}

// grant records an approval for cmd as analyzed in v. Policy decisions stay
// with authorize; grant only binds the outcome.
func (s *session) grant(route, cmd string, sandboxed bool, v safety.SafetyVerdict) *approval {
	return &approval{
		id: newApprovalID(), route: route, cmd: cmd, cwd: s.cwd, mode: s.readOnly, sandboxed: sandboxed,
		tier: v.RiskTier, policy: v.ApprovalPolicy, expires: s.clock().Add(approvalTTL),
	}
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
	if a == nil {
		return exec.Result{}, errNoApproval
	}
	if !a.used.CompareAndSwap(false, true) {
		return exec.Result{}, errApprovalUsed
	}
	if s.clock().After(a.expires) {
		return exec.Result{}, errApprovalExpired
	}
	if cmd != a.cmd || s.cwd != a.cwd || s.readOnly != a.mode {
		return exec.Result{}, errApprovalBinding
	}
	sandboxed := s.readOnly || a.sandboxed
	// Re-derive the verdict at launch: the approval must still describe
	// exactly what runs.
	v := s.analyze(cmd, sandboxed)
	if v.RiskTier != a.tier || v.ApprovalPolicy == safety.PolicyHardBlock || (a.sandboxed && v.RiskTier != safety.RiskReadOnly) {
		return exec.Result{}, errVerdictChanged
	}
	if sandboxed && !s.hasSandbox && a.sandboxed {
		return exec.Result{}, errors.New("kernel sandbox unavailable")
	}
	// FEATURE_LIST F: anything that can change state is recorded before it
	// runs. If the record cannot be written, refuse instead of running
	// unlogged. READ_ONLY runs are still logged afterwards, best effort.
	if v.RiskTier != safety.RiskReadOnly {
		if err := s.logIntent(a, v); err != nil {
			return exec.Result{}, fmt.Errorf("%w: %v", errAuditUnavailable, err)
		}
	}
	run := s.run
	if quiet {
		if s.capture == nil {
			return exec.Result{}, errors.New("capture unavailable")
		}
		run = s.capture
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
		if networkClients[b] {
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

// logIntent durably records an approved launch before it happens.
func (s *session) logIntent(a *approval, v safety.SafetyVerdict) error {
	if s.auditLogger == nil {
		return errors.New("audit logging is not initialized")
	}
	return s.auditLogger.Log(audit.Entry{
		UserInput: a.cmd, Route: a.route + ":intent", Command: a.cmd, Verdict: v,
		Approved: true, ExitCode: -1, ApprovalID: a.id,
	})
}

// analyze is safety.Analyze with the configured policy (user plus repo
// additions). The policy can only lift unknown binaries and add protected
// paths; see safety.Policy.
func (s *session) analyze(cmd string, readOnly bool) safety.SafetyVerdict {
	return safety.AnalyzeWithPolicy(cmd, readOnly, s.policy)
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
