package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/safety"
)

func printImpact(out io.Writer, p core.Impact) error {
	var text strings.Builder
	if p.Count != nil {
		_, _ = fmt.Fprintf(&text, "Blast radius: %d direct target(s) estimated.\n", *p.Count)
	} else {
		text.WriteString("Blast radius: " + p.Status + ".\n")
	}
	if p.Reason != "" {
		text.WriteString("  " + p.Reason + "\n")
	}
	for _, e := range p.Items {
		_, _ = fmt.Fprintf(&text, "  %s %s (%s)\n", e.Action, strconv.QuoteToASCII(e.Target), e.State)
	}
	if p.Count != nil && *p.Count > len(p.Items) {
		_, _ = fmt.Fprintf(&text, "  ... %d more\n", *p.Count-len(p.Items))
	}
	if p.Escalate && p.Count == nil && len(p.Items) == core.PreviewLimit {
		text.WriteString("  List limited to eight candidates.\n")
	}
	if p.Escalate {
		text.WriteString("  Elevated review. Guarded mutations require CONFIRM.\n")
	}
	if p.Hint != "" {
		text.WriteString("  Local dry-run hint (not executed): " + p.Hint + "\n")
	}
	n, err := io.WriteString(out, text.String())
	if err == nil && n != text.Len() {
		return io.ErrShortWrite
	}
	return err
}

// Standalone review deliberately runs before provider, sandbox, logging,
// and interactive startup. It never grants or consumes a launch token.
func previewCommand(args []string, out io.Writer) int {
	asJSON := len(args) > 0 && args[0] == "--json"
	if asJSON {
		args = args[1:]
	}
	if len(args) != 1 || !validCommand(args[0]) {
		fmt.Fprintln(os.Stderr, "usage: parry preview [--json] 'one shell command'")
		return exitUsage
	}
	cwd, err := os.Getwd()
	if err != nil {
		return exitDenied
	}
	cfg, err := config.Load(cwd)
	if err != nil || len(cfg.Warnings) > 0 {
		fmt.Fprintln(os.Stderr, "cannot load guarded policy for this directory")
		return exitDenied
	}
	v := safety.AnalyzeWithPolicy(args[0], false, cfg.GuardedPolicy())
	p := core.Preview(cwd, args[0])
	if v.RiskTier == safety.RiskReadOnly {
		p.Escalate = false
	}
	v = p.ReviewVerdict(v)
	if asJSON {
		if err := json.NewEncoder(out).Encode(map[string]any{
			"impact": p, "risk_tier": v.RiskTier, "approval_policy": v.ApprovalPolicy, "executed": false,
		}); err != nil {
			return exitExecFailed
		}
	} else {
		if _, err := fmt.Fprintf(out, "Guarded RW preview: %s (%s). Nothing executed.\n", v.RiskTier, v.ApprovalPolicy); err != nil {
			return exitExecFailed
		}
		if err := printImpact(out, p); err != nil {
			return exitExecFailed
		}
	}
	if v.ApprovalPolicy == safety.PolicyHardBlock {
		return exitDenied
	}
	return exitOK
}
