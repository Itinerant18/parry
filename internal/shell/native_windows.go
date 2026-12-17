// Package shell selects the shell used by execution, reviews and model context.
package shell

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// Ignore SHELL and relative matches, including executables in a repository.
func Path() string {
	for _, name := range []string{"pwsh.exe", "powershell.exe", "cmd.exe"} {
		if path, err := exec.LookPath(name); err == nil && filepath.IsAbs(path) {
			// App Execution Aliases are zero-length reparse points. They cannot
			// reliably be started suspended and put in a job as a normal image.
			if info, e := os.Stat(path); e == nil && info.Size() > 0 {
				return path
			}
		}
	}
	return ""
}

func Name() string {
	if strings.EqualFold(filepath.Base(Path()), "cmd.exe") {
		return "cmd"
	}
	return "powershell"
}

func Command(path, command, cwd string) *exec.Cmd {
	var c *exec.Cmd
	if strings.EqualFold(filepath.Base(path), "cmd.exe") {
		// CMD parses its own raw command line. /D disables registry AutoRun.
		c = exec.Command(path)
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + path + `" /D /V:OFF /S /C "` + command + `"`}
	} else {
		c = exec.Command(path, "-NoLogo", "-NoProfile", "-Command", command)
	}
	c.Dir = cwd
	return c
}

// LiteralArgs recognizes a single, static Windows command. Backslashes are
// path separators. Never evaluate expansion, redirection or script syntax.
func LiteralArgs(command string) ([]string, bool) {
	if strings.ContainsAny(command, "$&|<>^%!\x60\r\n\x00") {
		return nil, false
	}
	var args []string
	for rest := strings.TrimSpace(command); rest != ""; rest = strings.TrimSpace(rest) {
		var word string
		if rest[0] == '"' || rest[0] == '\'' {
			end := strings.IndexByte(rest[1:], rest[0])
			if end < 1 {
				return nil, false
			}
			word, rest = rest[1:end+1], rest[end+2:]
			if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
				return nil, false
			}
		} else {
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			word, rest = rest[:end], rest[end:]
			if strings.ContainsAny(word, "\"'#@,;{}()") {
				return nil, false
			}
		}
		args = append(args, word)
	}
	return args, len(args) > 0
}

// Absolute resolves relative and drive-rooted operands against the session.
func Absolute(cwd, target string) string {
	if filepath.IsAbs(target) {
		return filepath.Clean(target)
	}
	if vol := filepath.VolumeName(target); vol != "" {
		if strings.EqualFold(vol, filepath.VolumeName(cwd)) {
			return filepath.Join(cwd, target[len(vol):])
		}
		return filepath.Clean(vol + `\` + target[len(vol):])
	}
	if strings.HasPrefix(target, `\`) || strings.HasPrefix(target, "/") {
		return filepath.Clean(filepath.VolumeName(cwd) + target)
	}
	return filepath.Join(cwd, target)
}
