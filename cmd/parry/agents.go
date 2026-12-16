package main

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/redact"
	"github.com/Itinerant18/parry/internal/safety"
	"mvdan.cc/sh/v3/syntax"
)

type assessment struct {
	Decision  string          `json:"decision"`
	RiskTier  safety.RiskTier `json:"risk_tier"`
	Reason    string          `json:"reason"`
	Reasons   []string        `json:"reasons"`
	Binaries  []string        `json:"binaries"`
	Operators []string        `json:"operators,omitempty"`
	Hazards   []string        `json:"hazards"`
	Flags     []string        `json:"flags"`
	Breakdown []flagInfo      `json:"flag_breakdown,omitempty"`
}
type flagInfo struct {
	Binary      string `json:"binary"`
	Flag        string `json:"flag"`
	Explanation string `json:"explanation"`
	Verified    bool   `json:"verified"`
}

// Agent reads are unattended. Reject network clients (including tools that
// can reach a remote cluster or container daemon) even on a static GET.
func agentNetwork(bin string) bool {
	switch bin {
	case "kubectl", "docker", "podman", "fetch", "aws", "gcloud", "helm", "psql", "mysql", "ip", "ifconfig":
		return true
	}
	return networkClients[bin]
}

func assess(cmd string, v safety.SafetyVerdict, repoTools []string, help *session) assessment {
	a := assessment{RiskTier: v.RiskTier, Decision: "ask", Flags: []string{}, Reasons: []string{}, Hazards: []string{}, Binaries: []string{}}
	for _, bin := range v.ParsedBinaries {
		a.Binaries = append(a.Binaries, redact.Scrub(bin))
	}
	for _, h := range v.DetectedHazards {
		a.Hazards = append(a.Hazards, redact.Scrub(h))
	}
	for _, reason := range v.Reasons {
		a.Reasons = append(a.Reasons, redact.Scrub(reason))
	}
	switch {
	case v.BlockedInReadOnlyMode || v.ApprovalPolicy == safety.PolicyHardBlock:
		a.Decision = "deny"
	case v.RiskTier == safety.RiskReadOnly:
		switch {
		case len(v.ParsedBinaries) == 0:
			a.Reasons = append(a.Reasons, "No executable command identified")
		case slices.ContainsFunc(v.ParsedBinaries, agentNetwork):
			a.Reasons = append(a.Reasons, "Network clients require approval")
		case slices.ContainsFunc(v.ParsedBinaries, func(b string) bool { return slices.Contains(repoTools, b) }):
			a.Reasons = append(a.Reasons, "Repository-only tool requires approval")
		case len(v.DetectedHazards) > 0:
			a.Reasons = append(a.Reasons, "Shell hazards require approval")
		default:
			a.Decision = "allow"
		}
	}
	if len(a.Reasons) == 0 {
		if a.Decision == "allow" {
			a.Reasons = append(a.Reasons, "Read-only command")
		} else {
			a.Reasons = append(a.Reasons, "Explicit approval required")
		}
	}
	a.Reason = strings.Join(a.Reasons, ". ")
	a.describe(cmd, help)
	return a
}

var optionName = regexp.MustCompile(`^--?[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// Keep option names only. Never echo operands, attached credentials, or
// dynamic words. Limit both response size and the number of local probes.
func (a *assessment) describe(cmd string, help *session) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return
	}
	probes := 0
	syntax.Walk(f, func(node syntax.Node) bool {
		if help != nil && len(a.Operators) < 64 {
			switch n := node.(type) {
			case *syntax.BinaryCmd:
				a.Operators = append(a.Operators, n.Op.String()+" "+operatorMeaning[n.Op.String()])
			case *syntax.Redirect:
				a.Operators = append(a.Operators, n.Op.String()+" Redirect a file descriptor")
			case *syntax.CmdSubst:
				a.Operators = append(a.Operators, "Run a nested command and insert its output")
			}
		}
		c, ok := node.(*syntax.CallExpr)
		if !ok || len(c.Args) < 2 || len(a.Flags) >= 64 {
			return true
		}
		bin := c.Args[0].Lit()
		if bin == "" || redact.Scrub(bin) != bin || len(bin) > 80 {
			bin = "[unverified]"
		}
		var text string
		looked := false
		for _, w := range c.Args[1:] {
			name, _, _ := strings.Cut(w.Lit(), "=")
			if name == "--" || len(a.Flags) >= 64 {
				break
			}
			if !optionName.MatchString(name) || redact.Scrub(name) != name {
				continue
			}
			if !strings.HasPrefix(name, "--") && len(name) > 6 {
				continue
			}
			if help != nil && !looked && probes < 4 {
				text, _ = help.helpText(bin)
				probes++
				looked = true
			}
			for _, opt := range splitFlag(name) {
				if len(a.Flags) >= 64 {
					break
				}
				a.Flags = append(a.Flags, opt)
				line := redact.Scrub(helpLine(text, opt))
				info := flagInfo{bin, opt, line, line != ""}
				if !info.Verified {
					info.Explanation = "[unverified]"
				}
				a.Breakdown = append(a.Breakdown, info)
			}
		}
		return true
	})
}

// A separate allowlist limits the capabilities of the unattended MCP tool.
// AST READ_ONLY is necessary, but user-defined tools, interpreters, wrappers
// and tools with command hooks are not automatically trusted over MCP.
func localAgentTool(name string) bool {
	switch name {
	case "ls", "pwd", "echo", "printf", "true", "false", "test", "id", "whoami", "uname", "uptime",
		"cat", "head", "tail", "wc", "cut", "tr", "grep", "stat", "du", "df",
		"basename", "dirname", "realpath", "readlink", "cmp", "which":
		return true
	}
	return false
}

// Reject dynamic shell constructs before invoking /bin/sh. Static pipes and
// boolean chains are fine, provided every call is independently eligible.
func staticRead(cmd string) bool {
	// Check the /bin/sh grammar as well as the Bash AST used by safety.
	f, err := syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	allowed := true
	syntax.Walk(f, func(node syntax.Node) bool {
		if !allowed {
			return false
		}
		switch n := node.(type) {
		case nil, *syntax.File, *syntax.BinaryCmd, *syntax.Word, *syntax.SglQuoted, *syntax.DblQuoted:
		case *syntax.Lit:
			if strings.ContainsAny(n.Value, "\\*?[]{}") {
				allowed = false
			}
		case *syntax.Stmt:
			allowed = !n.Background && !n.Coprocess
		case *syntax.CallExpr:
			if len(n.Assigns) != 0 || len(n.Args) == 0 {
				allowed = false
				break
			}
			bin := n.Args[0].Lit()
			allowed = localAgentTool(bin) || ((filepath.Dir(bin) == "/bin" || filepath.Dir(bin) == "/usr/bin") && localAgentTool(filepath.Base(bin)) && filepath.Clean(bin) == bin)
		default:
			allowed = false
		}
		return allowed
	})
	return allowed
}

func agentSession(cwd string, cfg config.Loaded, logger *audit.Logger, available bool) *session {
	timeout := cfg.User.Timeout
	if timeout == 0 {
		timeout = 30
	}
	s := &session{guarded: true, loadPolicy: config.Load, cwd: cwd, readOnly: true, hasSandbox: available, policy: cfg.Policy, repoTools: cfg.RepoTools,
		timeout: time.Duration(timeout) * time.Second, auditLogger: logger}
	s.lookPath = func(name string) (string, error) {
		if localAgentTool(name) && !agentNetwork(name) {
			for _, dir := range []string{"/usr/bin", "/bin"} {
				path := filepath.Join(dir, name)
				if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0111 != 0 {
					return path, nil
				}
			}
		}
		return "", os.ErrNotExist
	}
	s.capture = func(ctx context.Context, command, dir string, ro bool, timeout time.Duration) exec.Result {
		if !ro {
			return exec.Result{ExitCode: 126, Stderr: "read-only required"}
		}
		return exec.CaptureAgent(ctx, command, dir, timeout)
	}
	return s
}

type toolOutput struct {
	assessment
	Stdout    string `json:"stdout,omitempty"`
	Stderr    string `json:"stderr,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	ExitCode  *int   `json:"exit_code,omitempty"`
}

func (s *session) runRead(cmd string) (toolOutput, bool) {
	v := s.analyze(cmd, true)
	r := toolOutput{assessment: assess(cmd, v, s.repoTools, nil)}
	ok, _ := s.autoRunnable(v)
	switch {
	case r.Decision != "allow" || !ok:
		r.Reason = "Only local READ_ONLY commands are permitted. " + r.Reason
	case s.auditLogger == nil:
		r.Reason = "Audit log unavailable"
	case !s.hasSandbox:
		r.Reason = "OS kernel sandbox unavailable"
	case !staticRead(cmd):
		r.Reason = "Unsupported unattended command. Use static local inspection commands."
	default:
		grant := s.grant("mcp_read", cmd, true, v)
		res, err := s.execute(grant, cmd, s.timeout, true)
		if err == nil {
			s.logRun(cmd, "mcp_read", cmd, v, grant, res.ExitCode, "")
			r.Stdout = agentOutput(res.Stdout, 16<<10)
			r.Stderr = agentOutput(res.Stderr, (16<<10)-len(r.Stdout))
			r.Truncated = len(res.Stdout) >= 16<<10 || len(res.Stderr) >= 16<<10 || len(res.Stdout)+len(res.Stderr) > 16<<10
			r.ExitCode = &res.ExitCode
			return r, res.ExitCode != 0
		}
		r.Reason = "Launch approval failed"
	}
	s.logAudit(cmd, "mcp_read", cmd, v, false, -1, "")
	r.Decision = "deny"
	return r, true
}

func agentOutput(s string, limit int) string {
	// A full tail may start in the middle of a credential. Drop that first
	// partial line before matching secrets, and suppress incomplete PEM data.
	if len(s) >= 16<<10 {
		_, s, _ = strings.Cut(s, "\n")
	}
	s = redact.Scrub(s)
	if strings.Contains(s, "PRIVATE KEY-----") {
		s = "[REDACTED]"
	}
	s = strings.ToValidUTF8(s, "�")
	if len(s) > limit {
		return strings.ToValidUTF8(s[:limit], "")
	}
	return s
}
