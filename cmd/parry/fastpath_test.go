package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/exec"
)

func TestWindowsCommandHints(t *testing.T) {
	missing := func(string) (string, error) { return "", errors.New("missing") }
	for _, tc := range []struct{ cmd, goos, want string }{
		{"cls", "linux", "clear"},
		{"ipconfig /all", "linux", "ip a"},
		{"ipconfig", "darwin", "ifconfig"},
		{"tasklist", "linux", "ps aux"},
		{"where python", "linux", "which"},
		{"findstr foo f.txt", "linux", "grep"},
		{"Get-ChildItem", "linux", "ls"},
		{"get-content notes.txt", "linux", "cat"},
		{"systeminfo", "linux", "uname -a"},
		{"POWERSHELL.EXE -c x", "linux", "pwsh"},
	} {
		d, ok := fastDiagnosis(tc.cmd, exec.Result{ExitCode: 127}, false, tc.goos, missing)
		if !ok || d.ErrorCategory != "windows_command" || !strings.Contains(d.ManualNextSteps[0], tc.want) || d.IsAutoFixable || d.SuggestedFixCommand != nil {
			t.Errorf("%s/%s: %+v", tc.cmd, tc.goos, d)
		}
		if h := windowsHint(tc.cmd, exec.Result{ExitCode: 127}, tc.goos, missing); !strings.Contains(h, tc.want) {
			t.Errorf("hint %q: %q", tc.cmd, h)
		}
	}
	// Only exit 127, and only for Windows names.
	if h := windowsHint("cls", exec.Result{ExitCode: 1}, "linux", missing); h != "" {
		t.Errorf("non-127 hinted: %q", h)
	}
	if h := windowsHint("jqq .", exec.Result{ExitCode: 127}, "linux", missing); h != "" {
		t.Errorf("unknown binary hinted: %q", h)
	}
	if d, _ := fastDiagnosis("jqq .", exec.Result{ExitCode: 127}, false, "linux", missing); d.ErrorCategory != "command_not_found" {
		t.Errorf("ordinary 127 changed: %+v", d)
	}
}

func TestRawShellWindowsHintSkipsTheModel(t *testing.T) {
	f := setup(t, "y\n")
	f.lookPath = func(string) (string, error) { return "", errors.New("missing") }
	f.results = []exec.Result{{ExitCode: 127, Stderr: "sh: ipconfig: not found"}}
	out := stdout(t, func() { f.handleShellCommand("ipconfig", "ipconfig", "shell", "") })
	if len(f.ai.diagnoses) != 0 {
		t.Fatal("raw shell failure called the LLM")
	}
	if !strings.Contains(out, "ip a") {
		t.Fatalf("no hint:\n%s", out)
	}
}
