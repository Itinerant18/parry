package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/llm"
	"github.com/Itinerant18/parry/internal/safety"
)

var portInLine = regexp.MustCompile(`:(\d{1,5})\b`)

// fastDiagnosis answers obvious failures locally in microseconds, before any
// model call. It only ever returns text: nothing here is auto-fixable, and
// nothing suggests sudo as an action parry would take.
func fastDiagnosis(cmd string, res exec.Result, sandboxed bool, goos string, lookPath func(string) (string, error)) (llm.ErrorDiagnosis, bool) {
	// stderr only: command output on stdout must not steer the diagnosis.
	out := res.Stderr
	lower := strings.ToLower(out)
	switch {
	case res.ExitCode == 127:
		bin := missingBinary(cmd, lookPath)
		if bin == "" {
			return llm.ErrorDiagnosis{}, false
		}
		if hint := windowsEquivalent(bin, goos); hint != "" {
			return llm.ErrorDiagnosis{
				ErrorCategory:    "windows_command",
				RootCause:        fmt.Sprintf("%q is a Windows CMD/PowerShell command.", bin),
				PlainExplanation: "This shell runs POSIX tools (exit 127).",
				ManualNextSteps:  []string{"Use: " + hint},
			}, true
		}
		return llm.ErrorDiagnosis{
			ErrorCategory:    "command_not_found",
			RootCause:        fmt.Sprintf("%q is not installed or not on PATH.", bin),
			PlainExplanation: "The shell could not find this program (exit 127).",
			ManualNextSteps:  installHints(bin, goos, lookPath),
		}, true
	case strings.Contains(lower, "eaddrinuse") || strings.Contains(lower, "address already in use"):
		d := llm.ErrorDiagnosis{
			ErrorCategory:    "port_in_use",
			RootCause:        "Another process is already listening on the requested port.",
			PlainExplanation: "Stop the other process or pick a different port.",
		}
		if port := busyPort(out); port != "" {
			inspect := fmt.Sprintf("ss -ltnp 'sport = :%s'", port)
			if goos == "darwin" {
				inspect = fmt.Sprintf("lsof -nP -iTCP:%s -sTCP:LISTEN", port)
			}
			d.RootCause = fmt.Sprintf("Port %s is already in use.", port)
			d.ManualNextSteps = []string{"Find the owner: " + inspect}
		} else {
			d.ManualNextSteps = []string{"List listening ports: ss -ltnp (Linux) or lsof -nP -iTCP -sTCP:LISTEN (macOS)"}
		}
		return d, true
	case sandboxed && strings.Contains(lower, "read-only file system"):
		// EROFS inside the kernel sandbox (:ro or auto-read) is the sandbox
		// working, not a permission bug.
		return llm.ErrorDiagnosis{
			ErrorCategory:    "read_only_mode",
			RootCause:        "The write was blocked by the OS kernel read-only sandbox (read-only mode or auto-read).",
			PlainExplanation: "Expected for sandboxed runs. Use :rw (and approve the command) only if you intend to write.",
		}, true
	// "Permission denied (publickey)" is an ssh/git auth failure, not file
	// permissions: leave it to the model.
	case (strings.Contains(lower, "permission denied") || strings.Contains(lower, "eacces")) && !strings.Contains(lower, "publickey"):
		return llm.ErrorDiagnosis{
			ErrorCategory:    "permission_denied",
			RootCause:        "The current user lacks permission for a file, directory or port.",
			PlainExplanation: "Check ownership and mode before changing anything. parry never retries with sudo.",
			ManualNextSteps:  []string{"Inspect: ls -ld <path> (or use a port above 1024)"},
		}, true
	}
	return llm.ErrorDiagnosis{}, false
}

// windowsEquivalents maps Windows muscle memory to POSIX tools: Linux first,
// then macOS when it differs. Hints are text only, never run.
var windowsEquivalents = map[string][2]string{
	"cls": {"clear"}, "dir": {"ls -la"}, "copy": {"cp"}, "xcopy": {"cp -r"}, "robocopy": {"rsync -a"},
	"move": {"mv"}, "del": {"rm"}, "erase": {"rm"}, "rd": {"rm -r"}, "md": {"mkdir -p"}, "ren": {"mv"},
	"where": {"which (or command -v)"}, "findstr": {"grep (or rg)"},
	"ipconfig": {"ip a", "ifconfig"}, "tasklist": {"ps aux"}, "taskkill": {"kill <pid> or pkill <name>"},
	"systeminfo": {"uname -a (and lscpu, free -h)", "uname -a (and sw_vers)"}, "ver": {"uname -r", "sw_vers"},
	"setx": {"export NAME=value (add it to your shell rc to persist)"},
	"clip": {"xclip -selection clipboard (clip.exe on WSL)", "pbcopy"},
	"start": {"xdg-open (explorer.exe on WSL)", "open"},
	"powershell": {"pwsh (or powershell.exe on WSL)"},
	// PowerShell cmdlets and aliases (case-insensitive).
	"get-childitem": {"ls -la"}, "gci": {"ls -la"}, "get-content": {"cat"}, "gc": {"cat"},
	"set-location": {"cd"}, "sl": {"cd"}, "get-location": {"pwd"}, "copy-item": {"cp"},
	"move-item": {"mv"}, "remove-item": {"rm"}, "select-string": {"grep (or rg)"}, "sls": {"grep (or rg)"},
	"get-process": {"ps aux"}, "gps": {"ps aux"}, "stop-process": {"kill <pid> or pkill <name>"},
	"invoke-webrequest": {"curl -LO <url>"}, "iwr": {"curl -LO <url>"},
	"invoke-restmethod": {"curl -s <url> | jq"}, "irm": {"curl -s <url> | jq"},
	"test-netconnection": {"nc -zv <host> <port> (or ping)"}, "tnc": {"nc -zv <host> <port> (or ping)"},
	"get-help": {"man (or tldr)"}, "clear-host": {"clear"}, "get-command": {"command -v"},
}

func windowsEquivalent(bin, goos string) string {
	e, ok := windowsEquivalents[strings.TrimSuffix(strings.ToLower(bin), ".exe")]
	if !ok {
		return ""
	}
	if goos == "darwin" && e[1] != "" {
		return e[1]
	}
	return e[0]
}

// windowsHint is the local answer for a raw shell command that failed with
// 127, which never reaches the model.
func windowsHint(cmd string, res exec.Result, goos string, lookPath func(string) (string, error)) string {
	if res.ExitCode != 127 {
		return ""
	}
	bin := missingBinary(cmd, lookPath)
	if h := windowsEquivalent(bin, goos); h != "" {
		return fmt.Sprintf("%s is a Windows command. Use: %s", bin, h)
	}
	return ""
}

// missingBinary picks the first statically parsed binary that is not on
// PATH. Binary names come from the AST, never from stderr text.
func missingBinary(cmd string, lookPath func(string) (string, error)) string {
	bins := safety.Analyze(cmd, false).ParsedBinaries
	for _, b := range bins {
		if lookPath == nil {
			return b
		}
		if _, err := lookPath(b); err != nil {
			return b
		}
	}
	return ""
}

func installHints(bin, goos string, lookPath func(string) (string, error)) []string {
	has := func(name string) bool {
		if lookPath == nil {
			return false
		}
		_, err := lookPath(name)
		return err == nil
	}
	hint := "Install the package that provides " + strconv.Quote(bin) + " with your package manager."
	switch {
	case goos == "darwin" && has("brew"):
		hint = "Try: brew install " + bin
	case has("apt-get"):
		hint = "Try: sudo apt install " + bin + " (package names can differ)"
	case has("dnf"):
		hint = "Try: sudo dnf install " + bin + " (package names can differ)"
	case has("pacman"):
		hint = "Try: sudo pacman -S " + bin + " (package names can differ)"
	case has("apk"):
		hint = "Try: sudo apk add " + bin + " (package names can differ)"
	}
	return []string{hint, "Or check for a typo in the command name."}
}

// busyPort extracts a valid TCP port from the line reporting the conflict.
func busyPort(out string) string {
	for _, line := range strings.Split(out, "\n") {
		l := strings.ToLower(line)
		if !strings.Contains(l, "eaddrinuse") && !strings.Contains(l, "address already in use") {
			continue
		}
		for _, m := range portInLine.FindAllStringSubmatch(line, -1) {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n <= 65535 {
				return m[1]
			}
		}
	}
	return ""
}
