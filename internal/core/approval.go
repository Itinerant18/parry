// Package core shares launch authorization and provider settings between frontends.
package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	id           string
	route        string
	cmd          string
	cwd          string
	mode         bool // session read-only mode when granted
	sandboxed    bool // run inside the kernel read-only sandbox
	tier         safety.RiskTier
	policy       safety.ApprovalPolicy
	expires      time.Time
	used         atomic.Bool
	snapshot     launchSnapshot
	policyDigest [32]byte
	guarded      bool
}

var (
	ErrNoApproval       = errors.New("no approval")
	ErrApprovalUsed     = errors.New("approval already used")
	ErrApprovalExpired  = errors.New("approval expired")
	ErrApprovalBinding  = errors.New("launch context changed or could not be verified, review the command again")
	ErrVerdictChanged   = errors.New("safety verdict changed since approval")
	ErrAuditUnavailable = errors.New("audit log unavailable, refusing to run this command unlogged")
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
	Guarded              bool
	Policy               safety.Policy
	Logger               *audit.Logger
}

func (g Gate) Bind(route, command string, sandboxed bool, verdict safety.SafetyVerdict, now time.Time) *Approval {
	return &Approval{
		snapshot: snapshotLaunch(g.CWD, command, g.Guarded || route != "shell", g.Guarded && verdict.RiskTier != safety.RiskReadOnly),
		guarded:  g.Guarded, policyDigest: policyDigest(g.Policy),
		id: newApprovalID(), route: route, cmd: command, cwd: g.CWD, mode: g.ReadOnly,
		sandboxed: sandboxed, tier: verdict.RiskTier, policy: verdict.ApprovalPolicy, expires: now.Add(ApprovalTTL)}
}

func (a *Approval) ID() string      { return a.id }
func (a *Approval) Route() string   { return a.route }
func (a *Approval) Command() string { return a.cmd }
func (a *Approval) Sandboxed() bool { return a.sandboxed }

// Revoke invalidates a review when preparation fails before Consume.
func (a *Approval) Revoke() {
	if a != nil {
		a.used.Store(true)
	}
}

// Impact returns a detached view of the same snapshot Consume validates.
func (a *Approval) Impact() Impact { return a.snapshot.report() }

// ReviewVerdict can only raise the confirmation requirement. Preserve the
// underlying AST decision separately for reclassification at consumption.
func (a *Approval) ReviewVerdict(v safety.SafetyVerdict) safety.SafetyVerdict {
	if !a.guarded {
		return v
	}
	return a.snapshot.impact.ReviewVerdict(v)
}

// ReviewVerdict applies the same escalation to plan-only and live reviews.
func (p Impact) ReviewVerdict(v safety.SafetyVerdict) safety.SafetyVerdict {
	if p.Status == Unavailable {
		v.ApprovalPolicy = safety.PolicyHardBlock
	}
	if v.ApprovalPolicy == safety.PolicyConfirmYN && p.Escalate {
		v.ApprovalPolicy = safety.PolicyTypeConfirm
	}
	return v
}

// PolicyDigest identifies the effective rule set without recording its contents.
func (a *Approval) PolicyDigest() string { return hex.EncodeToString(a.policyDigest[:]) }

func policyDigest(p safety.Policy) [32]byte {
	// Policy contains only string lists. A version separates future rule formats.
	data, _ := json.Marshal(p)
	return sha256.Sum256(append([]byte("parry-policy-v1\x00"), data...))
}

// Consume burns the approval even if validation or the mandatory intent write fails.
func (g Gate) Consume(a *Approval, command string, now time.Time) (safety.SafetyVerdict, error) {
	started := time.Now()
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
	if command != a.cmd || g.CWD != a.cwd || g.ReadOnly != a.mode || g.Guarded != a.guarded {
		return v, ErrApprovalBinding
	}
	v = safety.AnalyzeWithPolicy(command, g.ReadOnly || a.sandboxed, g.Policy)
	if v.BlockedInReadOnlyMode || v.RiskTier != a.tier || v.ApprovalPolicy != a.policy || v.ApprovalPolicy == safety.PolicyHardBlock || (a.sandboxed && v.RiskTier != safety.RiskReadOnly) {
		return v, ErrVerdictChanged
	}
	if (a.sandboxed || (g.Guarded && g.ReadOnly)) && !g.HasSandbox {
		return v, errors.New("kernel sandbox unavailable")
	}
	if policyDigest(g.Policy) != a.policyDigest {
		return v, ErrVerdictChanged
	}
	v = a.ReviewVerdict(v)
	if g.Guarded || v.RiskTier != safety.RiskReadOnly {
		if !a.snapshot.matches(g.CWD) {
			return v, ErrApprovalBinding
		}
		if g.Logger == nil || g.Logger.Path == "" {
			return v, ErrAuditUnavailable
		}
		if err := g.Logger.LogIntent(audit.Entry{PolicyDigest: a.PolicyDigest(), Decision: "authorized", UserInput: command, Route: a.route + ":intent", Command: command, Verdict: v, Approved: true, ExitCode: -1, ApprovalID: a.id}); err != nil {
			return v, fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
	}
	// A slow audit write can outlive the review or its filesystem snapshot.
	if !a.snapshot.matches(g.CWD) {
		return v, ErrApprovalBinding
	}
	if !now.Add(time.Since(started)).Before(a.expires) {
		return v, ErrApprovalExpired
	}
	return v, nil
}
