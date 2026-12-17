//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Itinerant18/parry/internal/targets"
)

func TestRPCImpactEscalation(t *testing.T) {
	s, dir := fixture(t)
	c := dial(t, start(t, s, dir))
	cmd := "touch a b c d e f g h i"
	c.mode("plan")
	plan := c.review(cmd)
	if plan["approval_id"] != nil || plan["impact"].(fields)["count"] != float64(9) {
		t.Fatal(plan)
	}
	c.mode("rw")
	r := c.review(cmd)
	if r["confirmation"] != "CONFIRM" || r["verdict"].(fields)["approval_policy"] != "type_confirm" || r["impact"].(fields)["count"] != float64(9) {
		t.Fatal(r)
	}
	for _, unsafe := range []string{"touch $TARGET", "mkdir -p one/two"} {
		if u := c.review(unsafe); u["confirmation"] != "CONFIRM" || u["impact"].(fields)["count"] != nil {
			t.Fatal(u)
		}
	}
	r = c.review(cmd)
	token := approval(r)
	token["confirmation"] = "yes"
	c.call("exec.run", token, -32001)
	if _, err := os.Stat(filepath.Join(s.cwd, "a")); !os.IsNotExist(err) {
		t.Fatal("weak approval ran")
	}
	if got := c.review("rm **/*.tmp"); got["approval_id"] != nil {
		t.Fatal(got)
	}
}

func TestExpiredDockerRows(t *testing.T) {
	s := session{rows: []targets.Target{{ID: "123456abcdef"}}, rowDeadline: time.Now().Add(-time.Second)}
	if _, err := s.selectTargets([]byte("[\"123456abcdef\"]")); err == nil || len(s.rows) != 0 || s.pending != nil {
		t.Fatal("expired selection advanced")
	}
}
