package llm

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsEnvAndNetwork(t *testing.T) {
	env := CollectEnvContext(t.TempDir(), false, nil)
	if env.OS != "windows" || env.Coreutils != "native" || env.Shell != "powershell" && env.Shell != "cmd" {
		t.Fatal(env)
	}
	for _, prompt := range []string{plannerPrompt, diagnosisPrompt} {
		if !strings.Contains(strings.ToLower(systemPrompt(prompt, env)), "native "+env.Shell) {
			t.Fatal("native instructions missing")
		}
	}
	for _, err := range []error{windows.WSAECONNREFUSED, windows.WSAECONNRESET} {
		if !connectionLost(fmt.Errorf("request: %w", err)) {
			t.Error(err)
		}
	}
}
