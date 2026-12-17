//go:build unix

package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Itinerant18/parry/internal/llm"
)

func TestStreamRedactionAcrossWrites(t *testing.T) {
	reader, writer := net.Pipe()
	defer func() { _ = reader.Close(); _ = writer.Close() }()
	if err := reader.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	output := &stream{wire: &wire{conn: writer, cancel: func() {}}, id: json.RawMessage("9"), method: "exec.stderr"}
	done := make(chan error, 1)
	go func() {
		for _, chunk := range []string{"TOK", "EN=priv", "ate\n-----BEGIN ", "PRIVATE KEY-----\nsensitive\n-----END PRIVATE KEY-----\n", strings.Repeat("z", 1<<18), "\nshort"} {
			if _, err := output.Write([]byte(chunk)); err != nil {
				done <- err
				return
			}
		}
		done <- output.flush()
		_ = writer.Close()
	}()
	var combined string
	dec := json.NewDecoder(reader)
	for dec.More() {
		var message fields
		if err := dec.Decode(&message); err != nil {
			t.Fatal(err)
		}
		combined += message["params"].(fields)["data"].(string)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(combined, "private") || strings.Contains(combined, "sensitive") || len(combined) > 128 ||
		!strings.Contains(combined, "[REDACTED]") || !strings.HasSuffix(combined, "short") {
		t.Fatalf("bad output: %.128q", combined)
	}
	if cap(output.partial) > 32768 {
		t.Fatalf("unbounded line %d", cap(output.partial))
	}
}

func TestPolicyChangeInvalidatesReview(t *testing.T) {
	s, dir := fixture(t)
	if err := os.Mkdir(filepath.Join(s.cwd, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	c := dial(t, start(t, s, dir))
	c.mode("rw")
	cmd := "echo hi > locked"
	token := approval(c.review(cmd))
	if token["confirmation"] != "yes" {
		t.Fatal(token)
	}
	if err := os.WriteFile(filepath.Join(s.cwd, ".parry.yaml"), []byte("policy:\n  protected_paths: [locked]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token["confirmation"] = "CONFIRM"
	c.call("exec.run", token, -32001)
	if _, err := os.Stat(filepath.Join(s.cwd, "locked")); !os.IsNotExist(err) {
		t.Fatal("outdated approval executed")
	}
	if r := c.review(cmd); r["confirmation"] != "CONFIRM" {
		t.Fatal(r)
	}
}

func TestReadOnlyLock(t *testing.T) {
	s, dir := fixture(t)
	s.lockRO = true
	c := dial(t, start(t, s, dir))
	c.call("session.set_mode", fields{"mode": "rw"}, -32001)
	if c.review("touch forbidden")["approval_id"] != nil {
		t.Fatal("write in locked mode")
	}
}

func TestIneligibleFailure(t *testing.T) {
	for _, cmd := range []string{"exit 130", "exit 124", "sleep 10"} {
		t.Run(cmd, func(t *testing.T) {
			s, dir := fixture(t)
			s.timeout = 200 * time.Millisecond
			s.client = testAI{plan: llm.CommandPlan{Command: &cmd}}
			c := dial(t, start(t, s, dir))
			c.mode("rw")
			result := c.call("planner.plan", fields{"prompt": "test"}, 0)
			run := c.call("exec.run", approval(result["review"].(fields)), 0)
			if run["can_diagnose"] != false || run["timed_out"] != (cmd == "sleep 10") {
				t.Fatal(run)
			}
			c.call("diagnose.error", fields{}, -32004)
		})
	}
}

func TestUntrustedDiscoveryRefused(t *testing.T) {
	s, dir := fixture(t)
	discovery, template := "touch bad", "docker stop <targets>"
	s.client = testAI{plan: llm.CommandPlan{Command: &template, IsTwoPhase: true, DiscoveryCommand: &discovery}}
	c := dial(t, start(t, s, dir))
	c.mode("rw")
	c.call("planner.plan", fields{"prompt": "test"}, -32001)
	if _, err := os.Stat(filepath.Join(s.cwd, "bad")); !os.IsNotExist(err) {
		t.Fatal("planner executed discovery")
	}
}
