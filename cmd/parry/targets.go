package main

import (
	"fmt"
	"strings"

	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/targets"
	"github.com/Itinerant18/parry/internal/tui"
)

// Target parsing and assembly live in internal/targets (pure, shared with
// the eval harness). These aliases keep the REPL code readable.
const (
	dockerStats       = targets.DockerStats
	placeholder       = targets.Placeholder
	stopTemplate      = targets.StopTemplate
	startTemplate     = targets.StartTemplate
	maxDiscoveryBytes = targets.MaxDiscoveryBytes
)

func dockerRows(intent, rows string) ([]targets.Target, string, error) {
	return targets.DockerRows(intent, rows)
}

// dockerTargets is the non-interactive selection: exactly the rows above
// one explicit threshold, as in v0.1.
func dockerTargets(intent, rows string) ([]string, error) {
	ids, limit, err := targets.SelectOverThreshold(intent, rows)
	if err != nil {
		return nil, err
	}
	fmt.Printf("Matched %d container(s). Only the memory filter applies (%s). Review the IDs below.\n", len(ids), limit)
	return ids, nil
}

func assemble(template string, ids []string) (string, error) { return targets.Assemble(template, ids) }

// verify re-runs the Phase 1 discovery command after a two-phase mutation
// succeeded and reports which targets are still listed (FEATURE_LIST V).
// It is READ_ONLY, sandboxed, captured, display-only and never diagnosed.
// Empty output is a valid answer here: every target is gone.
func (s *session) verify(raw, discovery string, ids []string) {
	if s.capture == nil || !s.hasSandbox || s.planOnly {
		return
	}
	v := s.analyze(discovery, true)
	if v.RiskTier != safety.RiskReadOnly || v.ApprovalPolicy == safety.PolicyHardBlock {
		return
	}
	a := s.grant("ai_verify", discovery, true, v)
	if s.guarded {
		fmt.Println("Verify targets with", shown(discovery))
		if !s.tty || !s.promptApproval(v, discovery) {
			s.logAudit(raw, "ai_verify", discovery, v, false, -1, "")
			fmt.Println("Verification skipped.")
			return
		}
	}
	res, err := s.execute(a, discovery, s.timeout, true)
	if err != nil {
		s.refuse(raw, "ai_verify", discovery, v, err)
		return
	}
	s.logRun(raw, "ai_verify", discovery, v, a, res.ExitCode, "")
	if res.ExitCode != 0 || res.Canceled || res.TimedOut || len(res.Stdout) >= maxDiscoveryBytes {
		fmt.Println(tui.Warn("Verification inconclusive: discovery failed or its output may be truncated."))
		return
	}
	if res.Stderr != "" {
		fmt.Println(tui.Warn("Verification inconclusive. Discovery reported errors."))
		return
	}
	listed := map[string]bool{}
	if res.Stdout != "" {
		rows, _, err := targets.DockerRows("", res.Stdout)
		if err != nil {
			fmt.Println(tui.Warn("Verification inconclusive. Invalid discovery output."))
			return
		}
		for _, row := range rows {
			listed[row.ID[:12]] = true
		}
	}
	var still []string
	for _, id := range ids {
		if len(id) < 12 {
			fmt.Println(tui.Warn("Verification inconclusive. Invalid container ID."))
			return
		}
		if listed[id[:12]] {
			still = append(still, id)
		}
	}
	if len(still) == 0 {
		fmt.Println(tui.OK(fmt.Sprintf("Verified: %d/%d target(s) no longer listed by discovery.", len(ids), len(ids))))
		return
	}
	fmt.Println(tui.Warn(fmt.Sprintf("Verification: %d/%d target(s) still listed: %s", len(still), len(ids), strings.Join(still, " "))))
}
