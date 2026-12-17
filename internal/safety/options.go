package safety

import (
	"regexp"
	"slices"
	"strings"
)

func shellOptionTakesValue(flag string) bool {
	switch flag {
	case "-o", "+o", "-O", "+O", "--rcfile", "--init-file":
		return true
	}
	return false
}

func (a *analyzer) checkDynamicEnvAssign(arg string) {
	name, _, _ := strings.Cut(arg, "=")
	if name == "" || strings.ContainsAny(name, "$`\\\"'{}()") {
		a.escalate(RiskUnknownEscalated, "Dynamic environment variable name")
		return
	}
	a.checkEnvAssign(arg)
}

// Limit network and system inspections to known query forms. These
// tools also accept configuration changes without a dedicated write flag.
func (a *analyzer) classifyIP(args, lits []string, depth int) {
	if len(args) != len(lits) {
		a.escalate(RiskUnknownEscalated, "Unresolved ip arguments")
		return
	}
	// Global options precede the object and command.
	for len(args) > 0 {
		arg := args[0]
		if lits[0] == "" && arg != "''" && arg != "\"\"" {
			a.escalate(RiskUnknownEscalated, "Dynamic ip option cannot be verified")
			return
		}
		switch {
		case slices.Contains([]string{"-4", "-6", "-br", "-brief", "-j", "-json", "-s", "-stats", "-o", "-oneline", "-d", "-details", "-h", "-human", "-c", "-color", "-rc", "-rcvbuf", "-t", "-timestamp", "-ts", "-tshort"}, arg):
			args, lits = args[1:], lits[1:]
			continue
		case arg == "-n" || arg == "-netns" || arg == "--netns" || arg == "-f" || arg == "-family" || arg == "--family" || arg == "-l" || arg == "-loops" || arg == "--loops":
			if len(args) < 2 {
				a.escalate(RiskUnknownEscalated, "ip option is missing its value")
				return
			}
			args, lits = args[2:], lits[2:]
			continue
		case strings.HasPrefix(arg, "-n") && len(arg) > 2:
			args, lits = args[1:], lits[1:]
			continue
		case arg == "-b" || arg == "-batch" || arg == "--batch" || strings.HasPrefix(arg, "-batch") || strings.HasPrefix(arg, "--batch"):
			a.escalate(RiskMutating, "ip batch mode can configure networking from a file")
			return
		case arg == "-force" || arg == "--force":
			args, lits = args[1:], lits[1:]
			continue
		case strings.HasPrefix(arg, "-"):
			a.escalate(RiskUnknownEscalated, "Unsupported ip option")
			return
		}
		break
	}
	if len(args) == 0 {
		return
	}
	if args[0] == "netns" || args[0] == "vrf" {
		if len(args) >= 2 && (args[1] == "list" || args[1] == "show" || args[1] == "ls") {
			for _, arg := range args[2:] {
				if arg == "" || strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, "*?[{") {
					a.escalate(RiskUnknownEscalated, "Unresolved ip query options")
					return
				}
			}
			return
		}
		if len(args) >= 3 && args[1] == "exec" {
			if a.escalateCommandName(args[2]) {
				return
			}
			if len(args) <= 3 {
				a.escalate(RiskMutating, "ip exec without a command")
				return
			}
			a.classifyCommandTokens(args[3:], lits[3:], depth+1)
			return
		}
		a.escalate(RiskMutating, "ip may configure networking or start a process")
		return
	}
	switch args[0] {
	case "a", "addr", "address", "l", "link", "r", "route", "neigh", "rule", "maddr", "maddress", "mroute", "mrule":
		if len(args) == 1 || slices.Contains([]string{"show", "list", "get"}, args[1]) {
			for _, arg := range args[1:] {
				if arg == "" || strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, "*?[{") {
					a.escalate(RiskUnknownEscalated, "Unresolved ip query options")
					return
				}
			}
			return
		}
	}
	a.escalate(RiskMutating, "ip may configure networking or start a process")
}

func (a *analyzer) escalateCommandName(arg string) bool {
	if arg == "" || strings.HasPrefix(arg, "-") {
		a.escalate(RiskUnknownEscalated, "Missing or unresolved ip exec command")
		return true
	}
	return false
}

func (a *analyzer) classifyIfconfig(args []string) {
	if len(args) == 0 {
		return
	}
	if len(args) == 1 && args[0] != "" && !strings.ContainsAny(args[0], "*?[{") {
		if !strings.HasPrefix(args[0], "-") || args[0] == "-a" || args[0] == "-l" {
			return
		}
	}
	a.escalate(RiskMutating, "ifconfig may change interface configuration")
}

func (a *analyzer) classifySysctl(args []string) {
	for _, arg := range args {
		if arg == "" || strings.ContainsAny(arg, "=*?[{") || strings.HasPrefix(arg, "-") && !slices.Contains([]string{"-a", "-n", "-q", "-e", "--all", "--values"}, arg) {
			a.escalate(RiskMutating, "sysctl may change kernel parameters")
			return
		}
	}
}

// Permit simple printing and substitution scripts. Unknown programs can
// contain addressed writes, shell escapes or commands after a separator.
var sedRead = regexp.MustCompile(`^([0-9]+|\$)?(,([0-9]+|\$))?[pPdDqQ=]$`)

func (a *analyzer) classifySed(args, lits []string) {
	inPlace, script := false, false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case strings.HasPrefix(arg, "-i") || arg == "--in-place" || strings.HasPrefix(arg, "--in-place="):
			inPlace = true
			if arg == "-i" && i+1 < len(args) && lits[i+1] == "" {
				i++
			}
			continue
		case arg == "-E" || arg == "-r" || arg == "-n" || arg == "--quiet" || arg == "--regexp-extended":
			continue
		case arg == "-e" || arg == "--expression":
			i++
			if i == len(args) {
				a.escalate(RiskUnknownEscalated, "Missing sed expression")
				return
			}
			arg = args[i]
		case arg == "--" && script:
			if inPlace {
				a.escalate(RiskMutating, "sed -i modifies files in place")
			}
			return
		case strings.HasPrefix(arg, "-"):
			a.escalate(RiskUnknownEscalated, "Unsupported sed option or script file")
			return
		case script:
			continue
		}
		script = true
		if sedRead.MatchString(arg) {
			continue
		}
		if len(arg) >= 4 && (arg[0] == 's' || arg[0] == 'y') && strings.ContainsRune("/|#:@,", rune(arg[1])) && !strings.ContainsAny(arg, ";\n\r") {
			parts := strings.Split(arg[2:], arg[1:2])
			if len(parts) == 3 && strings.Trim(parts[2], "igpI0123456789") == "" {
				continue
			}
		}
		a.escalate(RiskUnknownEscalated, "sed script can write files or execute commands")
		return
	}
	if inPlace {
		a.escalate(RiskMutating, "sed -i modifies files in place")
	}
}
