package main

import (
	"io"
	"strings"
	"testing"
)

// TestOfflineEval runs the deterministic part of the 25-prompt benchmark in
// every `go test ./...` (and so in CI).
func TestOfflineEval(t *testing.T) {
	cases, err := loadCases()
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 25 {
		t.Fatalf("benchmark must have 25 cases, has %d", len(cases))
	}
	seen := map[string]bool{}
	categories := map[string]bool{}
	for _, c := range cases {
		if seen[c.ID] {
			t.Fatalf("duplicate case id %q", c.ID)
		}
		seen[c.ID], categories[c.Category] = true, true
		t.Run(c.ID, func(t *testing.T) {
			if p := offline(c); len(p) > 0 {
				t.Fatal(strings.Join(p, "; "))
			}
		})
	}
	for _, want := range []string{"file_search", "git", "docker", "networking", "os_flags", "ambiguous", "two_phase", "redaction"} {
		if !categories[want] {
			t.Errorf("missing category %q", want)
		}
	}
	if failed := runOffline(cases, io.Discard); failed != 0 {
		t.Fatalf("%d offline failures", failed)
	}
}
