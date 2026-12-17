package exec

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/shell"
	"golang.org/x/sys/windows"
)

func TestWindowsDirectories(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "two words (x86)")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	var state DirectoryState
	cwd := root
	for _, tc := range []struct{ cmd, want string }{
		{"CD /d \"" + sub + "\"", sub}, {"cd -", root}, {"pushd \".\\two words (x86)\"", sub}, {"dirs -l", sub}, {"popd", root}, {"cd -", sub}, {"Set-Location ..", root},
	} {
		r := state.RunWithPolicy(t.Context(), tc.cmd, cwd, false, time.Second, io.Discard, io.Discard, safety.Policy{})
		if r.ExitCode != 0 || r.NewCWD != tc.want {
			t.Fatalf("%s: %+v", tc.cmd, r)
		}
		if tc.cmd == "dirs -l" && r.Stdout != sub+" "+root+"\n" {
			t.Fatal(r.Stdout)
		}
		cwd = r.NewCWD
	}
}

func TestWindowsShell(t *testing.T) {
	for _, tc := range []struct {
		cmd string
		tty bool
	}{
		{"python", true}, {"node.exe", true}, {"cmd", true}, {"pwsh.exe", true}, {"ssh example", true}, {"vim", true}, {"powershell -Command echo", false}, {"cmd.exe /C dir", false}, {"python -c test", false},
	} {
		if WantsTTY(tc.cmd) != tc.tty {
			t.Error(tc.cmd)
		}
	}
	cwd := t.TempDir()
	r := RunTo(t.Context(), "echo native", cwd, true, 10*time.Second, io.Discard, io.Discard)
	if r.ExitCode != 0 || strings.TrimSpace(r.Stdout) != "native" {
		t.Fatal(shell.Path(), r)
	}
	for _, cmd := range []string{"echo hi > marker", "New-Item marker", "echo $(New-Item marker)"} {
		if r := RunTo(t.Context(), cmd, cwd, true, time.Second, io.Discard, io.Discard); r.ExitCode != 126 {
			t.Fatalf("%s: %+v", cmd, r)
		}
	}
	if _, err := os.Stat(filepath.Join(cwd, "marker")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if r := NewPTYShell().Run(t.Context(), "echo native", cwd, time.Second); r.ExitCode == 0 || !strings.Contains(r.Stderr, "Windows") {
		t.Fatal(r)
	}
}

// Use the test image for both levels so the test depends on no external
// programs. The parent publishes the child PID only after successful spawn.
func TestJobHelper(t *testing.T) {
	switch os.Getenv("PARRY_JOB_TEST") {
	case "leader":
		c := exec.Command(os.Args[0], "-test.run=^TestJobHelper$")
		c.Env = append(os.Environ(), "PARRY_JOB_TEST=child")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("pid", []byte(strconv.Itoa(c.Process.Pid)), 0600); err != nil {
			t.Fatal(err)
		}
		if os.Getenv("PARRY_LEADER_EXIT") == "1" {
			return
		}
	case "child":
	default:
		return
	}
	time.Sleep(30 * time.Second)
}

func TestWindowsJobTree(t *testing.T) {
	for _, mode := range []string{"cancel", "timeout", "leader-exit"} {
		t.Run(mode, func(t *testing.T) {
			c := exec.Command(os.Args[0], "-test.run=^TestJobHelper$")
			c.Dir = t.TempDir()
			c.Env = append(os.Environ(), "PARRY_JOB_TEST=leader")
			if mode == "leader-exit" {
				c.Env = append(c.Env, "PARRY_LEADER_EXIT=1")
			}
			wait := 10 * time.Second
			if mode == "timeout" {
				wait = 3 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), wait)
			defer cancel()
			done := make(chan Result, 1)
			go func() { done <- runGroup(ctx, c, io.Discard) }()
			var pid int
			for pid == 0 && ctx.Err() == nil {
				b, _ := os.ReadFile(filepath.Join(c.Dir, "pid"))
				pid, _ = strconv.Atoi(string(b))
				time.Sleep(10 * time.Millisecond)
			}
			if mode == "cancel" {
				cancel()
			}
			r := <-done
			if pid == 0 || mode == "cancel" && !r.Canceled || mode == "timeout" && !r.TimedOut || mode == "leader-exit" && r.ExitCode != 0 {
				t.Fatalf("child %d: %+v", pid, r)
			}
			h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
			if err == windows.ERROR_INVALID_PARAMETER {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = windows.CloseHandle(h) }()
			if status, e := windows.WaitForSingleObject(h, 2000); e != nil || status != windows.WAIT_OBJECT_0 {
				t.Fatalf("descendant %d survived %s: %v", pid, mode, e)
			}
		})
	}
}
