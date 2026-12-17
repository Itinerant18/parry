package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Itinerant18/parry/internal/shell"
	"golang.org/x/sys/windows"
)

func accountID() string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return u.User.Sid.String()
}

// Go loads Windows file IDs lazily. Cache each ID now, before the user
// reviews the command, so an equal-size replacement cannot pass validation.
func pinIdentity(info os.FileInfo) bool { return info == nil || os.SameFile(info, info) }

func resolveReviewFile(cwd, name string, executable bool) (reviewFile, bool) {
	f := reviewFile{name: name, executable: executable}
	path := shell.Absolute(cwd, name)
	// Reviewing user or model input must not connect to an SMB server or open a device namespace.
	if strings.HasPrefix(filepath.VolumeName(path), `\\`) {
		return f, false
	}
	if executable && !strings.ContainsAny(name, "/\\:") {
		// A builtin has no PATH entry. Recheck at consumption in case one appears.
		resolved, err := exec.LookPath(name)
		if err != nil {
			return f, resolved == ""
		}
		path = resolved
	}
	f.path = path
	var err error
	f.link, err = os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return f, false
	}
	f.info, err = os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		return f, false
	}
	f.parent, err = os.Stat(filepath.Dir(path))
	if err != nil && !os.IsNotExist(err) {
		return f, false
	}
	return f, pinIdentity(f.link) && pinIdentity(f.info) && pinIdentity(f.parent)
}

// Never apply Unix glob semantics to PowerShell providers.
func globNames(string, string) ([]string, bool) { return nil, false }

func (s *launchSnapshot) review(_ string, cmd string, estimate bool, add func(string, bool)) {
	// Recognize one literal output redirect. Never execute PowerShell to
	// discover operands, expand expressions, or resolve provider paths.
	left, right, redirect := strings.Cut(cmd, ">")
	args, ok := shell.LiteralArgs(left)
	if !ok {
		s.impact = unknownImpact("Cannot determine targets of a Windows expression")
		return
	}
	add(args[0], true)
	if redirect {
		dest, ok := shell.LiteralArgs(strings.TrimPrefix(right, ">"))
		if !ok || len(dest) != 1 {
			s.impact = unknownImpact("Cannot determine redirect destination")
			return
		}
		add(dest[0], false)
		switch strings.ToLower(args[0]) {
		case "echo", "write-output", "pwd", "get-location":
			args = []string{"out-file", dest[0]}
		default:
			s.impact = unknownImpact("Additional command effects possible")
			return
		}
	}
	p := s.windowsTargets(args, add)
	if estimate {
		s.impact = p
	}
}
