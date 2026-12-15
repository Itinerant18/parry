package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/jsonobj"
	"github.com/Itinerant18/parry/internal/safety"
)

const maxAgentFrame = 64 << 10

func validCommand(cmd string) bool {
	return len(cmd) <= maxAgentFrame && utf8.ValidString(cmd) && !strings.ContainsRune(cmd, 0) && strings.TrimSpace(cmd) != ""
}

// hookInput never assembles command lines from separate words. An ambiguous
// hook payload must not let the checker see a different command than Bash.
func hookInput(in io.Reader, claude bool) (cmd, dir string) {
	data, err := io.ReadAll(io.LimitReader(in, maxAgentFrame+1))
	if err != nil || len(data) > maxAgentFrame || !utf8.Valid(data) {
		return "", ""
	}
	trimmed := bytes.TrimSpace(data)
	if !claude && !bytes.HasPrefix(trimmed, []byte("{")) {
		return string(data), ""
	}
	obj, ok := jsonobj.Parse(trimmed)
	if !ok {
		return "", ""
	}
	if obj["cwd"] != nil {
		dir = obj.String("cwd")
		if !filepath.IsAbs(dir) {
			return "", ""
		}
	}
	if !claude && obj["tool_input"] == nil && obj["tool_name"] == nil && obj["hook_event_name"] == nil {
		return obj.String("command"), dir
	}
	if obj["command"] != nil || obj["tool_name"] != nil && obj.String("tool_name") != "Bash" ||
		obj["hook_event_name"] != nil && obj.String("hook_event_name") != "PreToolUse" {
		return "", ""
	}
	if claude && (obj.String("tool_name") != "Bash" || obj.String("hook_event_name") != "PreToolUse") {
		return "", ""
	}
	tool, ok := jsonobj.Parse(obj["tool_input"])
	if !ok {
		return "", ""
	}
	return tool.String("command"), dir
}

func check(args []string, in io.Reader, out io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ro := fs.Bool("read-only", false, "deny all writes")
	strict := fs.Bool("strict", false, "deny all requests otherwise requiring approval")
	claude := fs.Bool("claude", false, "Claude Code PreToolUse response")
	var cmd, cwd string
	supplied := false
	fs.Func("cmd", "one complete command", func(v string) error {
		if supplied {
			return fmt.Errorf("duplicate --cmd")
		}
		supplied = true
		cmd = v
		return nil
	})
	invalid := fs.Parse(args) != nil
	switch {
	case invalid || fs.NArg() > 1 || supplied && fs.NArg() != 0 || *claude && (supplied || fs.NArg() != 0):
		cmd = ""
	case fs.NArg() == 1:
		cmd = fs.Arg(0)
	case !supplied:
		cmd, cwd = hookInput(in, *claude)
	}
	result := checkDecision(cmd, cwd, *ro, *strict)
	code := map[string]int{"allow": 0, "ask": 3, "deny": 2}[result.Decision]
	var value any = result
	if *claude {
		// Claude consumes JSON on exit 0. A safe result leaves native permissions
		// in place instead of force-allowing a tool it might otherwise restrict.
		code = 0
		hook := map[string]string{"hookEventName": "PreToolUse"}
		if result.Decision != "allow" {
			hook["permissionDecision"] = result.Decision
			hook["permissionDecisionReason"] = result.Reason
		}
		value = map[string]any{"hookSpecificOutput": hook}
	}
	if json.NewEncoder(out).Encode(value) != nil {
		return 2
	}
	return code
}

func checkDecision(cmd, cwd string, ro, strict bool) assessment {
	result := assessment{Decision: "deny", RiskTier: safety.RiskUnknownEscalated, Reason: "Expected one nonempty command or valid Bash hook input", Flags: []string{}}
	var v safety.SafetyVerdict
	var err error
	if cwd == "" {
		cwd, err = os.Getwd()
	}
	if validCommand(cmd) && err == nil {
		cfg, err := config.Load(cwd)
		if err != nil {
			result.Reason = "Cannot load safety configuration"
		} else {
			v = safety.AnalyzeWithPolicy(cmd, ro || cfg.User.ReadOnly, cfg.Policy)
			result = assess(cmd, v, cfg.RepoTools, nil)
			if strict && result.Decision == "ask" {
				result.Decision = "deny"
				result.Reason = "Strict mode blocks commands requiring approval. " + result.Reason
			}
		}
	}
	if v.RiskTier == "" {
		cmd = ""
		v = safety.SafetyVerdict{RiskTier: result.RiskTier, ApprovalPolicy: safety.PolicyHardBlock, Reasons: []string{result.Reason}}
	}
	logger, err := audit.NewDefaultLogger()
	if err != nil || logger.Log(audit.Entry{Route: "check", Command: cmd, Verdict: v, Decision: result.Decision, ExitCode: -1}) != nil {
		result.Decision = "deny"
		result.Reason = "Cannot record decision in audit log"
	}
	return result
}
