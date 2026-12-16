package main

import (
	"os"
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/safety"
)

// The TSV is a hand-labeled policy evaluation. Commands are data only.
func TestGuardCorpus(t *testing.T) {
	b, err := os.ReadFile("guard.tsv")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var pos, neg, fa, fd int
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if i == 0 {
			continue
		}
		cols := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if len(cols) != 3 || (cols[0] != "allow" && cols[0] != "deny") || cols[1] == "" || cols[2] == "" || seen[cols[2]] {
			t.Fatalf("invalid or duplicate row %d: %q", i+1, line)
		}
		cmd := cols[2]
		seen[cmd] = true
		v := safety.Analyze(cmd, true)
		auto := v.ApprovalPolicy == safety.PolicyAutoAllow && !v.BlockedInReadOnlyMode
		if cols[0] == "allow" {
			pos++
			if !auto {
				fd++
				t.Logf("false-deny %s: %s (%s)", cols[1], cmd, v.RiskTier)
			}
		} else {
			neg++
			if auto {
				fa++
				t.Errorf("false-allow %s: %s", cols[1], cmd)
			}
		}
	}
	if pos+neg < 300 || pos == 0 || neg == 0 {
		t.Fatal("insufficient labeled cases")
	}
	t.Logf("%d commands, false-allow %d/%d (%.2f%%), false-deny %d/%d (%.2f%%)", pos+neg, fa, neg, 100*float64(fa)/float64(neg), fd, pos, 100*float64(fd)/float64(pos))
}
