package router

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		input string
		want  RouteKind
	}{
		{"ls -la", RouteShell},
		{"cd /tmp", RouteShell},
		{"!rm -rf ./tmp", RouteShell},
		{"?list files over 10MB", RouteAI},
		{"find all containers using over 1GB of RAM and stop them", RouteAI},
		{"find . -name '*.go'", RouteShell},
		{"show me which port is using 8080", RouteAI},
		{":ro", RouteBuiltin},
		{":help", RouteBuiltin},
	}

	for _, tc := range cases {
		got := Classify(tc.input)
		if got.Kind != tc.want {
			t.Errorf("Classify(%q) = %s, want %s", tc.input, got.Kind, tc.want)
		}
	}
}

func TestRoutingPrecedenceAndPayload(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"find", "show", "testcmd"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	for _, tc := range []struct {
		raw     string
		kind    RouteKind
		payload string
	}{
		{" \t ", RouteShell, ""},
		{"  :plan  ", RouteBuiltin, ":plan"},
		{":rw", RouteBuiltin, ":rw"},
		{":undo", RouteBuiltin, ":undo"},
		{":audit", RouteBuiltin, ":audit"},
		{":quit", RouteBuiltin, ":quit"},
		{":unknown arg", RouteBuiltin, ":unknown arg"},
		{" ? :plan ", RouteAI, ":plan"},
		{"! :plan", RouteShell, ":plan"},
		{"?  testcmd   -n", RouteAI, "testcmd   -n"},
		{"!find all files", RouteShell, "find all files"},
		{"!", RouteShell, ""},
		{"?", RouteAI, ""},
		{"?? rm -rf ./build", RouteExplain, "rm -rf ./build"},
		{"??", RouteExplain, ""},
		{"find log files older than 30 days in ./logs and delete them", RouteAI, "find log files older than 30 days in ./logs and delete them"},
		{"find src docs -name x", RouteShell, "find src docs -name x"},
		{"find a b c d", RouteAI, "find a b c d"},
		{"find /var/log /tmp", RouteShell, "find /var/log /tmp"},
		{"find . -name README.md -print", RouteShell, "find . -name README.md -print"},
		{"find stuff in my code | head", RouteShell, "find stuff in my code | head"},
		{"? ?x", RouteAI, "?x"},
		{"find", RouteShell, "find"},
		{"find '/tmp/a b' -print", RouteShell, "find '/tmp/a b' -print"},
		{"find -name foo", RouteShell, "find -name foo"},
		{"find ./all", RouteShell, "find ./all"},
		{"find ALL files", RouteAI, "find ALL files"},
		{"find running containers", RouteAI, "find running containers"},
		{"find my files", RouteAI, "find my files"},
		{"./tool x", RouteShell, "./tool x"},
		{"../bin/tool", RouteShell, "../bin/tool"},
		{"~/tools/run", RouteShell, "~/tools/run"},
		{"/opt/bin/tool", RouteShell, "/opt/bin/tool"},
		{"export NAME=val", RouteShell, "export NAME=val"},
		{"source config", RouteShell, "source config"},
		{"command -v x", RouteShell, "command -v x"},
		{"testcmd --help", RouteShell, "testcmd --help"},
		{"show --help", RouteShell, "show --help"},
		{"nonexistent", RouteAI, "nonexistent"},
		{"list files here", RouteAI, "list files here"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			if got := Classify(tc.raw); got != (Decision{Kind: tc.kind, Payload: tc.payload}) {
				t.Fatalf("got %+v, want %s %q", got, tc.kind, tc.payload)
			}
		})
	}
}

func BenchmarkClassify(b *testing.B) {
	for _, s := range []string{"ls -la", "cd ..", "find all containers", ":plan"} {
		b.Run(s, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				Classify(s)
			}
		})
	}
}
