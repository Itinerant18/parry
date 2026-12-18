package safety

import (
	"regexp"
	"runtime"
	"strings"
)

// AnalyzeNative adds the Windows command language boundary at every launch
// gate. Analyze and AnalyzeWithPolicy continue to describe Bash (including
// the Bash hook and the offline corpus), independent of the host.
func AnalyzeNative(cmd string, ro bool, p Policy) SafetyVerdict {
	if runtime.GOOS != "windows" {
		return AnalyzeWithPolicy(cmd, ro, p)
	}
	return analyzeWindows(cmd, ro, p)
}

// Download-and-execute is the Windows spelling of curl | sh. PowerShell
// ignores a backtick before an ordinary letter, so match without them.
var (
	winDownload = regexp.MustCompile(`(?i)\b(irm|iwr|invoke-restmethod|invoke-webrequest|curl(\.exe)?|wget(\.exe)?|start-bitstransfer|bitsadmin(\.exe)?|certutil(\.exe)?)\b|downloadstring|downloadfile|downloaddata|net\.webclient`)
	winExecute  = regexp.MustCompile(`(?i)\b(iex|invoke-expression)\b|\|\s*&?\s*['"]?(powershell|pwsh|cmd|sh|bash)(\.exe)?\b`)
	winForce    = regexp.MustCompile(`(?i)^-f(o(r(c(e)?)?)?)?(:\$?true)?$`)
)

func analyzeWindows(cmd string, ro bool, p Policy) SafetyVerdict {
	if plain := strings.ReplaceAll(cmd, "`", ""); winDownload.MatchString(plain) && winExecute.MatchString(plain) {
		v := AnalyzeWithPolicy(cmd, ro, p)
		v.RiskTier, v.ApprovalPolicy = RiskDestructive, PolicyHardBlock
		v.DetectedHazards = append(v.DetectedHazards, "remote_code_execution")
		v.Reasons = append(v.Reasons, "Downloaded content is executed (irm | iex)")
		v.BlockedInReadOnlyMode = ro
		return v
	}
	fields := strings.Fields(cmd)
	simple := len(fields) > 0 && strings.HasPrefix(strings.TrimLeft(cmd, " \t"), fields[0]) && !strings.ContainsAny(cmd, "\x00\r\n\x60$@%#!^&;|<>()\u2018\u2019\u201c\u201d")
	name := ""
	if simple {
		name = strings.ToLower(fields[0])
		// Only replace recognized literal command names for analysis. The
		// original command is always used for binding, display and execution.
		alias := ""
		switch name {
		case "get-childitem", "gci", "dir", "ls", "get-item", "get-filehash", "test-path":
			alias = "ls"
		case "get-content", "cat", "type":
			alias = "cat"
		case "get-location", "pwd":
			alias = "pwd"
		case "write-output", "echo":
			alias = "echo"
		case "cd", "set-location", "chdir", "push-location", "pop-location", "pushd", "popd":
			alias = "cd"
		case "md", "new-item", "ni", "mkdir":
			alias = "mkdir"
		case "remove-item", "del", "erase", "rd", "ri", "rm", "rmdir":
			alias = "rm"
		}
		if alias != "" && !strings.ContainsAny(cmd, "{}") {
			v := AnalyzeWithPolicy(alias+strings.TrimLeft(cmd, " \t")[len(fields[0]):], ro, p)
			if len(v.ParsedBinaries) > 0 {
				v.ParsedBinaries[0] = name
			}
			// New-Item -Force replaces an existing file with an empty one.
			if (name == "new-item" || name == "ni") && v.RiskTier == RiskMutating {
				for _, f := range fields[1:] {
					if winForce.MatchString(f) {
						v.RiskTier, v.ApprovalPolicy = RiskDestructive, PolicyTypeConfirm
						v.Reasons = append(v.Reasons, "New-Item -Force overwrites an existing file")
						break
					}
				}
			}
			return windowsSensitive(v, cmd, p)
		}
	}
	v := AnalyzeWithPolicy(cmd, ro, p)
	if v.ApprovalPolicy == PolicyHardBlock {
		return v
	}
	// Redirects and file cmdlets alike: any write that names a sensitive path.
	if v = windowsSensitive(v, cmd, p); v.RiskTier == RiskDestructive {
		return v
	}
	// PowerShell expressions, CMD expansion, ambiguous aliases and Windows
	// options can write even when a Bash parser sees only arguments.
	if v.RiskTier == RiskReadOnly && (!simple || !windowsReadSyntax(name, cmd, fields)) {
		v.RiskTier, v.ApprovalPolicy = RiskUnknownEscalated, PolicyTypeConfirm
		v.Reasons = append(v.Reasons, "Cannot prove this Windows command is read-only")
		if ro {
			v.BlockedInReadOnlyMode = true
			v.ApprovalPolicy = PolicyHardBlock
		}
	}
	return v
}

// windowsSensitive raises a MUTATING command that names a protected Windows
// or user path, in native spelling and case-insensitively.
func windowsSensitive(v SafetyVerdict, cmd string, p Policy) SafetyVerdict {
	if v.RiskTier != RiskMutating {
		return v
	}
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "\\", "/")) }
	target := norm(cmd)
	protected := []string{"/windows/system32/", ".git/hooks", ".git/config", ".ssh", "authorized_keys", ".aws", "/parry/credentials", "/.parry/audit.jsonl",
		"/start menu/programs/startup", "/microsoft/windows/powershell/", "/documents/powershell/", "/documents/windowspowershell/"}
	for _, pp := range p.ProtectedPaths {
		if pp != "" {
			protected = append(protected, norm(pp))
		}
	}
	for _, pp := range protected {
		if strings.Contains(target, pp) {
			v.RiskTier, v.ApprovalPolicy = RiskDestructive, PolicyTypeConfirm
			v.Reasons = append(v.Reasons, "Windows command writes to a sensitive path")
			return v
		}
	}
	return v
}

func windowsReadSyntax(name, cmd string, fields []string) bool {
	if strings.ContainsAny(name, "/\\:") || strings.ContainsAny(cmd, "{}") && name != "docker" {
		return false
	}
	switch name {
	case "sort", "date", "wget", "sc", "find":
		return false
	case "curl":
		// Windows PowerShell aliases curl to Invoke-WebRequest. Reject
		// ambiguous switches (including abbreviated -OutFile).
		return len(fields) == 3 && fields[1] == "-s" && (strings.HasPrefix(fields[2], "https://") || strings.HasPrefix(fields[2], "http://"))
	}
	return true
}
