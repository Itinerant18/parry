// Package shell selects the shell used by execution, reviews and model context.
package shell

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Ignore SHELL and relative matches, including executables in a repository.
func Path() string {
	for _, name := range []string{"pwsh.exe", "pwsh", "powershell.exe", "cmd.exe"} {
		if path, err := exec.LookPath(name); err == nil && filepath.IsAbs(path) {
			if !strings.EqualFold(filepath.Ext(path), ".exe") {
				continue
			}
			if info, e := os.Stat(path); e == nil && info.Mode().IsRegular() && info.Size() > 0 {
				return path
			}
			if name == "pwsh.exe" {
				if target := powerShellAlias(path); target != "" {
					return target
				}
			}
		}
	}
	return ""
}

// Store installs expose pwsh.exe as a zero-length App Execution Alias.
// Start the actual image so it can be suspended and assigned to a Job Object.
func powerShellAlias(path string) string {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var buf [windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE]byte
	var n uint32
	if windows.DeviceIoControl(h, windows.FSCTL_GET_REPARSE_POINT, nil, 0, &buf[0], uint32(len(buf)), &n, nil) != nil {
		return ""
	}
	target := aliasTarget(buf[:n])
	if info, err := os.Stat(target); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		return target
	}
	return ""
}

func aliasTarget(data []byte) string {
	// IO_REPARSE_TAG_APPEXECLINK: header, version, then NUL-terminated
	// UTF-16 strings for the package family, app ID and executable.
	if len(data) < 12 || len(data)%2 != 0 || binary.LittleEndian.Uint32(data) != 0x8000001b {
		return ""
	}
	units := make([]uint16, (len(data)-12)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[12+2*i:])
	}
	fields := strings.SplitN(string(utf16.Decode(units)), "\x00", 4)
	if len(fields) != 4 || fields[0] != "Microsoft.PowerShell_8wekyb3d8bbwe" ||
		!filepath.IsAbs(fields[2]) || !strings.EqualFold(filepath.Base(fields[2]), "pwsh.exe") {
		return ""
	}
	return fields[2]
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
