package main

import (
	"errors"
	"runtime"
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
	if strings.Contains(out, "ip a") == (runtime.GOOS == "windows") {
		t.Fatalf("unexpected platform hint:\n%s", out)
	}
}

func TestFileCommandHintsWithoutPathSearch(t *testing.T) {
	noLookup := func(name string) (string, error) { t.Fatalf("looked up %q", name); return "", nil }
	for _, tc := range []struct{ names, linux, mac string }{
		{"md", "mkdir -p", ""}, {"rd", "rmdir", ""}, {"del erase Remove-Item", "rm", ""},
		{"xcopy XCOPY.EXE", "cp -r", ""}, {"robocopy", "rsync -a", ""}, {"ren rni Rename-Item Move-Item", "mv", ""},
		{"mklink", "ln -s", ""}, {"attrib", "lsattr", "chflags"}, {"icacls", "getfacl", "chmod"},
		{"takeown", "chown", ""}, {"fc Compare-Object", "diff", ""}, {"comp", "cmp", ""},
		{"compact", "gzip", ""}, {"expand", "cabextract", ""}, {"makecab", "gcab", ""},
		{"certutil Get-FileHash", "sha256sum", "shasum -a 256"}, {"fsutil", "stat", ""},
		{"chkdsk", "fsck", "diskutil verifyVolume"}, {"cls", "clear", ""}, {"dir gci Get-ChildItem", "ls -la", ""},
		{"findstr sls Select-String", "grep", ""}, {"where", "command -v", ""},
		{"Get-Location", "pwd", ""}, {"Set-Location", "cd", ""}, {"Push-Location", "pushd", ""}, {"Pop-Location", "popd", ""},
		{"New-Item", "touch", ""}, {"Copy-Item cpi", "cp", ""}, {"Clear-Content clc", "truncate -s 0", ": >"},
		{"Get-Content", "cat", ""}, {"Set-Content Out-File", ">", ""}, {"Add-Content", ">>", ""},
		{"Tee-Object", "tee", ""}, {"Measure-Object", "wc", ""}, {"Sort-Object", "sort", ""}, {"Get-Unique", "uniq", ""},
		{"Get-Acl", "getfacl", "ls -le"}, {"Set-Acl", "setfacl", "chmod"}, {"Compress-Archive", "zip -r", ""},
		{"Expand-Archive", "unzip", ""}, {"Get-PSDrive", "df -h", ""}, {"Get-Volume", "lsblk", "diskutil list"},
		{"Resolve-Path", "realpath", ""}, {"Split-Path", "dirname", ""}, {"Join-Path", "printf", ""},
		{"Test-Path", "test -e", ""}, {"Invoke-Item", "xdg-open", "open"}, {"Format-Hex fhx", "hexdump -C", ""},
	} {
		for _, name := range strings.Fields(tc.names) {
			for _, platform := range []string{"linux", "darwin"} {
				cmd := name + " example.txt"
				want := tc.linux
				if platform == "darwin" && tc.mac != "" {
					want = tc.mac
				}
				res := exec.Result{ExitCode: 127, Stderr: "untrusted text"}
				hint := windowsHint(cmd, res, platform, noLookup)
				d, ok := fastDiagnosis(cmd, res, false, platform, noLookup)
				if !strings.Contains(hint, want) || !ok || d.ErrorCategory != "windows_command" || d.IsAutoFixable || d.SuggestedFixCommand != nil || !strings.Contains(strings.Join(d.ManualNextSteps, " "), want) {
					t.Errorf("%s/%s: %q %+v", name, platform, hint, d)
				}
			}
		}
	}
}

func BenchmarkWindowsHint(b *testing.B) {
	for _, cmd := range []string{"md example", "xcopy source destination /E", "Get-FileHash file.txt"} {
		b.Run(cmd, func(b *testing.B) {
			for b.Loop() {
				windowsHint(cmd, exec.Result{ExitCode: 127}, "linux", nil)
			}
		})
	}
}
