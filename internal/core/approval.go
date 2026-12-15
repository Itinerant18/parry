// Package core shares launch authorization and provider settings between frontends.
package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/safety"
)

// ApprovalTTL bounds the time between review and launch.
const ApprovalTTL = 60 * time.Second

// Approval binds one decision to an exact command. Atomic consumption
// prevents a second launch, including after a failed validation.
type Approval struct {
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
	ErrNoApproval       = errors.New("no approval")
	ErrApprovalUsed     = errors.New("approval already used")
	ErrApprovalExpired  = errors.New("approval expired")
	ErrApprovalBinding  = errors.New("approval does not match this command, directory or mode")
	ErrVerdictChanged   = errors.New("safety verdict changed since approval")
	ErrAuditUnavailable = errors.New("audit log unavailable, refusing to run a state-changing command unlogged")
)

func newApprovalID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand never fails on supported platforms
	return hex.EncodeToString(b)
}

// Gate contains the current session inputs, re-evaluated at consumption.
type Gate struct {
	CWD                  string
	ReadOnly, HasSandbox bool
	Policy               safety.Policy
	Logger               *audit.Logger
}

func (g Gate) Bind(route, command string, sandboxed bool, verdict safety.SafetyVerdict, now time.Time) *Approval {
	return &Approval{id: newApprovalID(), route: route, cmd: command, cwd: g.CWD, mode: g.ReadOnly,
		sandboxed: sandboxed, tier: verdict.RiskTier, policy: verdict.ApprovalPolicy, expires: now.Add(ApprovalTTL)}
}

func (a *Approval) ID() string      { return a.id }
func (a *Approval) Route() string   { return a.route }
func (a *Approval) Command() string { return a.cmd }
func (a *Approval) Sandboxed() bool { return a.sandboxed }

// Consume burns the approval even if validation or the mandatory intent write fails.
func (g Gate) Consume(a *Approval, command string, now time.Time) (safety.SafetyVerdict, error) {
	var v safety.SafetyVerdict
	if a == nil {
		return v, ErrNoApproval
	}
	if !a.used.CompareAndSwap(false, true) {
		return v, ErrApprovalUsed
	}
	if !now.Before(a.expires) {
		return v, ErrApprovalExpired
	}
	if command != a.cmd || g.CWD != a.cwd || g.ReadOnly != a.mode {
		return v, ErrApprovalBinding
	}
	v = safety.AnalyzeWithPolicy(command, g.ReadOnly || a.sandboxed, g.Policy)
	if v.RiskTier != a.tier || v.ApprovalPolicy != a.policy || v.ApprovalPolicy == safety.PolicyHardBlock || (a.sandboxed && v.RiskTier != safety.RiskReadOnly) {
		return v, ErrVerdictChanged
	}
	if a.sandboxed && !g.HasSandbox {
		return v, errors.New("kernel sandbox unavailable")
	}
	if v.RiskTier != safety.RiskReadOnly {
		if g.Logger == nil || g.Logger.Path == "" {
			return v, ErrAuditUnavailable
		}
		if err := g.Logger.Log(audit.Entry{UserInput: command, Route: a.route + ":intent", Command: command, Verdict: v, Approved: true, ExitCode: -1, ApprovalID: a.id}); err != nil {
			return v, fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
	}
	return v, nil
}
