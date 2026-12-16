package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/safety"
)

func TestGuardRequiresConsent(t *testing.T) {
	for _, cmd := range []string{"touch report", "curl https://example.invalid", "docker ps"} {
		f := setup(t, "y\nCONFIRM\n")
		f.guarded = true
		if _, a := f.authorize(cmd, cmd, "shell", ""); a != nil {
			t.Errorf("granted non-interactive approval for %s", cmd)
		}
	}
	f := setup(t, "")
	f.guarded, f.readOnly, f.hasSandbox = true, true, false
	if _, a := f.authorize("pwd", "pwd", "shell", ""); a != nil {
		t.Fatal("guard silently lost kernel sandbox")
	}
	f.handleBuiltin(":rw")
	if !f.readOnly {
		t.Fatal("non-interactive mode switch")
	}
}

func TestGuardNonInteractiveReadOnlyDoesNotPanic(t *testing.T) {
	f := setup(t, "")
	f.guarded = true
	if _, a := f.authorize("pwd", "pwd", "ai", ""); a != nil {
		t.Fatal("non-interactive read-only command received approval")
	}
	if len(f.launches) != 0 {
		t.Fatal("non-interactive read-only command executed")
	}
}

func TestGuardRejectsReviewDrift(t *testing.T) {
	for _, change := range []string{"policy", "target", "cwd", "environment", "invalid", "audit"} {
		t.Run(change, func(t *testing.T) {
			f := setup(t, "")
			f.guarded = true
			cmd := "touch 'review me'"
			a := f.grant("ai", cmd, false, f.analyze(cmd, false))
			switch change {
			case "policy":
				f.policy.ProtectedPaths = []string{"/unrelated"}
			case "target":
				if err := os.WriteFile(filepath.Join(f.cwd, "review me"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "cwd":
				f.cwd = filepath.Join(f.cwd, "sub")
				if err := os.Mkdir(f.cwd, 0700); err != nil {
					t.Fatal(err)
				}
				a = f.grant("ai", cmd, false, f.analyze(cmd, false))
				if err := os.Rename(f.cwd, f.cwd+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(f.cwd, 0700); err != nil {
					t.Fatal(err)
				}
			case "environment":
				t.Setenv("PARRY_TEST_REVIEW_DRIFT", "changed")
			case "invalid":
				f.loadPolicy = func(string) (config.Loaded, error) { return config.Loaded{Warnings: []string{"malformed"}}, nil }
			case "audit":
				cmd = "pwd"
				a = f.grant("shell", cmd, false, f.analyze(cmd, false))
				f.auditLogger = nil
			}
			if _, err := f.execute(a, cmd, 0, false); err == nil {
				t.Fatal("stale approval was accepted")
			}
			f.loadPolicy = nil
			if _, err := f.execute(a, cmd, 0, false); !errors.Is(err, core.ErrApprovalUsed) {
				t.Fatalf("failed execution did not burn approval: %v", err)
			}
			if len(f.launches) > 0 {
				t.Fatal("unexpected execution")
			}
		})
	}
}

func TestGuardRefreshAfterCD(t *testing.T) {
	f := setup(t, "")
	f.guarded = true
	f.loadPolicy = func(dir string) (config.Loaded, error) {
		cfg := config.Loaded{}
		cfg.Policy.ProtectedPaths = []string{filepath.Join(dir, "protected")}
		return cfg, nil
	}
	f.cwd = t.TempDir()
	_, a := f.authorize("pwd", "pwd", "shell", "")
	if a == nil || f.policy.ProtectedPaths[0] != filepath.Join(f.cwd, "protected") {
		t.Fatal("policy not reloaded")
	}
	if _, err := f.execute(a, "pwd", 0, false); err != nil {
		t.Fatal(err)
	}
	if n, _, _, err := f.auditLogger.Verify(""); err != nil || n != 1 {
		t.Fatalf("missing linked intent: %d %v", n, err)
	}
	if env := f.env(); env.CWD != "" || len(env.RecentHistory) > 0 {
		t.Fatal("guard leaked cwd or history")
	}
}

func TestGuardIgnoresRepoDowngrade(t *testing.T) {
	f := setup(t, "y\n")
	f.guarded = true
	f.loadPolicy = func(string) (config.Loaded, error) {
		return config.Loaded{Policy: safety.Policy{PromptTools: []string{"repotool"}, ProtectedPaths: []string{"locked"}}}, nil
	}
	if v := f.analyze("repotool", false); v.ApprovalPolicy != safety.PolicyTypeConfirm {
		t.Fatal(v)
	}
	if v := f.analyze("echo hi > locked", false); v.ApprovalPolicy != safety.PolicyTypeConfirm {
		t.Fatal(v)
	}
	f.diagnose("false", exec.Result{ExitCode: 1, Stdout: "private output"}, false)
	if len(f.ai.diagnoses) != 0 {
		t.Fatal("shared failure output without user consent")
	}
}
