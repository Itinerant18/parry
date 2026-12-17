package safety

import (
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

func analyzeWindows(cmd string, ro bool, p Policy) SafetyVerdict {
	// Bash unescapes Windows separators. Check native spelling as well,
	// including case-insensitive protected directories in output redirects.
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "\\", "/")) }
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
		case "md", "new-item", "mkdir":
			alias = "mkdir"
		case "remove-item", "del", "erase", "rd", "ri", "rm", "rmdir":
			alias = "rm"
		}
		if alias != "" && !strings.ContainsAny(cmd, "{}") {
			v := AnalyzeWithPolicy(alias+strings.TrimLeft(cmd, " \t")[len(fields[0]):], ro, p)
			if len(v.ParsedBinaries) > 0 {
				v.ParsedBinaries[0] = name
			}
			return v
		}
	}
	v := AnalyzeWithPolicy(cmd, ro, p)
	if v.ApprovalPolicy == PolicyHardBlock {
		return v
	}
	if strings.Contains(cmd, ">") && v.RiskTier == RiskMutating {
		target := norm(cmd)
		for _, protected := range []string{"/windows/system32/", ".git/hooks", ".git/config", ".ssh", ".aws", "/parry/credentials", "/.parry/audit.jsonl"} {
			if strings.Contains(target, protected) {
				v.RiskTier, v.ApprovalPolicy = RiskDestructive, PolicyTypeConfirm
				v.Reasons = append(v.Reasons, "Windows redirect targets a sensitive path")
				return v
			}
		}
		for _, protected := range p.ProtectedPaths {
			if protected != "" && strings.Contains(target, norm(protected)) {
				v.RiskTier, v.ApprovalPolicy = RiskDestructive, PolicyTypeConfirm
				v.Reasons = append(v.Reasons, "Windows redirect targets a protected path")
				return v
			}
		}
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
