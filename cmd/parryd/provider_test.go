//go:build unix

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Itinerant18/parry/internal/llm"
)

// Exercise the real Ollama connector through all six RPCs. The fixture only
// proposes fixed local commands, never arbitrary text from the request.
func TestOllamaThroughUnixSocket(t *testing.T) {
	s, dir := fixture(t)
	if !s.available {
		t.Skip("kernel sandbox unavailable")
	}
	const secret = "private-fixture-value"
	file := filepath.Join(s.cwd, "fixture")
	if err := os.WriteFile(file, []byte("TOKEN="+secret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Format   map[string]any `json:"format"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || r.URL.Path != "/api/chat" || len(payload.Messages) != 2 || payload.Format["additionalProperties"] != false {
			t.Error("invalid Ollama request")
			http.Error(w, "invalid", 400)
			return
		}
		text := payload.Messages[1].Content
		if strings.Contains(text, secret) || !strings.Contains(text, "[REDACTED]") {
			t.Error("unscrubbed provider context")
		}
		var result any
		switch calls.Add(1) {
		case 1:
			cmd := "cat fixture; false"
			result = llm.CommandPlan{TargetOS: "linux", Command: &cmd, Tokens: []llm.CommandToken{}, ModelRiskHint: "destructive"}
		case 2:
			if !strings.Contains(text, "<untrusted_terminal_output>") || !strings.Contains(text, "</untrusted_terminal_output>") {
				t.Error("missing diagnosis boundary")
			}
			fix := "echo fixed"
			result = llm.ErrorDiagnosis{ErrorCategory: "runtime_error", IsAutoFixable: true, SuggestedFixCommand: &fix, FixDiffNotes: []string{}, ManualNextSteps: []string{}}
		default:
			t.Error("unexpected provider request")
			return
		}
		data, err := json.Marshal(result)
		if err != nil {
			t.Error(err)
			return
		}
		if err = json.NewEncoder(w).Encode(fields{"done": true, "done_reason": "stop", "message": fields{"content": string(data)}}); err != nil {
			t.Error(err)
		}
	}))
	defer stub.Close()
	var err error
	s.client, err = llm.NewConnector(llm.Config{Provider: "ollama", BaseURL: stub.URL, Model: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, start(t, s, dir))
	c.mode("ro")
	if r := c.call("session.route", fields{"input": "pwd"}, 0); r["kind"] != "shell" {
		t.Fatal(r)
	}
	if c.review("touch forbidden")["approval_id"] != nil {
		t.Fatal("approved write")
	}
	plan := c.call("planner.plan", fields{"prompt": "test TOKEN=" + secret}, 0)["review"].(fields)
	if plan["command"] != "cat fixture; false" || plan["confirmation"] != "yes" || plan["sandboxed"] != true {
		t.Fatal(plan)
	}
	res := c.call("exec.run", approval(plan), 0)
	if res["exit_code"] != float64(1) || res["can_diagnose"] != true || c.streams["exec.stdout"] != "TOKEN=[REDACTED]\n" {
		t.Fatal(res, c.streams)
	}
	fix := c.call("diagnose.error", fields{}, 0)["review"].(fields)
	if fix["command"] != "echo fixed" || fix["approval_id"] == plan["approval_id"] {
		t.Fatal(fix)
	}
	c.call("exec.run", approval(fix), 0)
	if calls.Load() != 2 || c.streams["exec.stdout"] != "fixed\n" {
		t.Fatal("expected two provider calls and approved fix")
	}
	log, err := os.ReadFile(s.logger.Path)
	if err != nil || strings.Contains(string(log), secret) {
		t.Fatal("invalid audit record")
	}
}
