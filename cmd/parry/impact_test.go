package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/llm"
)

type shortPreviewWriter struct{}

func (shortPreviewWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func TestStandalonePreview(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("PARRY_PROVIDER", "unavailable")
	var out bytes.Buffer
	if code := previewCommand([]string{"--json", "touch example"}, &out); code != 0 {
		t.Fatal(code)
	}
	var result struct {
		Executed bool
		Impact   struct{ Count *int }
	}
	if json.Unmarshal(out.Bytes(), &result) != nil || result.Executed || result.Impact.Count == nil || *result.Impact.Count != 1 {
		t.Fatal(out.String())
	}
	if code := previewCommand([]string{"echo $(touch marker) > output"}, &out); code != 0 || !strings.Contains(out.String(), "unknown") {
		t.Fatal(code, out.String())
	}
	if code := previewCommand([]string{"touch 'bad\x1b[2J\u202ename'"}, &out); code != 0 || strings.ContainsAny(out.String(), "\x1b\u202e") {
		t.Fatal("unsafe preview")
	}
	if code := previewCommand([]string{"touch example"}, shortPreviewWriter{}); code != exitExecFailed {
		t.Fatal(code)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
		t.Fatal("preview changed working directory", entries, err)
	}
}

func TestGuardPlanDoesNotTrustDryRun(t *testing.T) {
	f := setup(t, "y\n")
	f.guarded, f.planOnly = true, true
	f.ai.plan = llm.CommandPlan{Command: ptr("git clean -fd"), DryRunCommand: ptr("touch fake-dry-run")}
	out := stdout(t, func() { f.handleAIIntent("request", "request") })
	if strings.Contains(out, "fake-dry-run") || !strings.Contains(out, "git clean -nd") || len(f.launches) > 0 {
		t.Fatal(out, f.launches)
	}
}

func TestPreviewRefusesBadSelectionAndStaleRows(t *testing.T) {
	for _, selection := range [][]int{{0, 0}, {0, -1}, {0, 3}, {0}} {
		now := time.Now()
		f := pickerSetup(t, "y\n", func(string, []string, []bool) ([]int, error) {
			if len(selection) == 1 {
				now = now.Add(2 * time.Minute)
			}
			return selection, nil
		})
		f.now = func() time.Time { return now }
		f.handleAIIntent("request", "request")
		if len(f.launches) != 1 || f.lastRollback != "" {
			t.Fatal("mutation after invalid picker result", selection, f.launches)
		}
	}
}

func TestInvalidVerificationNeverClaimsSuccess(t *testing.T) {
	for _, res := range []exec.Result{{Stdout: "garbage\n"}, {Stdout: pickerRows + pickerRows}, {Stderr: "partial"}, {Stdout: "123456abcdef api 2GiB / wrong\n"}} {
		f := setup(t, "").withCapture()
		f.results = []exec.Result{res}
		out := stdout(t, func() { f.verify("request", dockerStats, []string{"123456abcdef"}) })
		if !strings.Contains(out, "inconclusive") || strings.Contains(out, "Verified:") {
			t.Fatal(out)
		}
	}
}
