package safety

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

// RiskTier represents the deterministic severity of a shell command.
type RiskTier string

const (
	RiskReadOnly         RiskTier = "READ_ONLY"
	RiskMutating         RiskTier = "MUTATING"
	RiskDestructive      RiskTier = "DESTRUCTIVE"
	RiskUnknownEscalated RiskTier = "UNKNOWN_ESCALATED"
)

func tierRank(t RiskTier) int {
	switch t {
	case RiskReadOnly:
		return 0
	case RiskMutating:
		return 1
	case RiskDestructive:
		return 2
	case RiskUnknownEscalated:
		return 3
	default:
		return 3
	}
}

// ApprovalPolicy defines the required user confirmation gate.
type ApprovalPolicy string

const (
	PolicyAutoAllow   ApprovalPolicy = "auto_allow"
	PolicyConfirmYN   ApprovalPolicy = "confirm_yn"
	PolicyTypeConfirm ApprovalPolicy = "type_confirm"
	PolicyHardBlock   ApprovalPolicy = "hard_block"
)

// SafetyVerdict is the deterministic output of the local AST safety engine.
type SafetyVerdict struct {
	RiskTier              RiskTier       `json:"risk_tier"`
	ApprovalPolicy        ApprovalPolicy `json:"approval_policy"`
	ParsedBinaries        []string       `json:"parsed_binaries"`
	DetectedHazards       []string       `json:"detected_hazards"`
	Reasons               []string       `json:"reasons"`
	BlockedInReadOnlyMode bool           `json:"blocked_in_readonly_mode"`
}

var (
	awkSystem = regexp.MustCompile(`\bsystem\s*\(`)

	readOnlyBinaries = map[string]bool{
		"ls": true, "ll": true, "la": true, "cat": true, "head": true, "tail": true,
		"less": true, "more": true, "grep": true, "egrep": true, "fgrep": true, "rg": true,
		"ag": true, "fd": true, "pwd": true, "whoami": true, "id": true, "uname": true,
		"date": true, "uptime": true, "df": true, "du": true, "free": true, "ps": true,
		"top": true, "htop": true, "lsof": true, "wc": true, "sort": true, "uniq": true,
		"cut": true, "tr": true, "jq": true, "yq": true, "which": true, "whereis": true,
		"type": true, "file": true, "stat": true, "diff": true, "cmp": true, "echo": true,
		"printf": true, "true": true, "false": true, "test": true, "[": true, "basename": true,
		"dirname": true, "realpath": true, "readlink": true, "tree": true, "history": true,
		"dig": true, "nslookup": true, "host": true, "ping": true, "ifconfig": true, "ip": true,
		"netstat": true, "ss": true, "sw_vers": true, "sysctl": true, "vm_stat": true,
		"bat": true, "batcat": true, "eza": true, "exa": true, "lsd": true, "dust": true,
		"duf": true, "ncdu": true, "tac": true, "nl": true, "rev": true, "strings": true,
		"hexdump": true, "xxd": true, "od": true, "zcat": true, "gzcat": true, "bzcat": true,
		"xzcat": true, "zless": true, "zgrep": true, "locate": true, "plocate": true,
		"comm": true, "paste": true, "fold": true, "column": true, "md5sum": true,
		"sha1sum": true, "sha256sum": true, "shasum": true, "b2sum": true, "cksum": true,
		"getfacl": true, "lsattr": true, "dirs": true,
	}

	mutatingBinaries = map[string]bool{
		"mkdir": true, "touch": true, "cp": true, "mv": true, "ln": true, "tee": true,
		"install": true, "tar": true, "unzip": true, "zip": true, "gzip": true, "gunzip": true,
		"rsync": true, "scp": true, "brew": true, "npm": true, "pnpm": true, "yarn": true,
		"pip": true, "pip3": true, "uv": true, "go": true, "cargo": true, "make": true,
		"open": true, "pbcopy": true, "xclip": true, "cd": true, "export": true,
		// The guard corpus denies cd. Apply the same floor to stack changes.
		"pushd": true, "popd": true,
		"bzip2": true, "bunzip2": true, "xz": true, "unxz": true, "zstd": true,
		"unzstd": true, "7z": true, "patch": true, "split": true, "csplit": true,
		"mktemp": true, "rename": true, "xdg-open": true, "explorer.exe": true,
	}

	destructiveBinaries = map[string]bool{
		"rm": true, "rmdir": true, "shred": true, "srm": true, "unlink": true,
		"dd": true, "mkfs": true, "fdisk": true, "diskutil": true, "parted": true,
		"chmod": true, "chown": true, "chgrp": true, "chattr": true, "setfacl": true,
		"kill": true, "killall": true, "pkill": true, "truncate": true,
		"shutdown": true, "reboot": true, "halt": true, "poweroff": true,
		"iptables": true, "nft": true, "ufw": true, "pfctl": true,
		"useradd": true, "userdel": true, "usermod": true, "passwd": true,
		"launchctl": true, "systemctl": true, "crontab": true,
	}

	privilegeWrappers = map[string]bool{
		"sudo": true, "doas": true, "su": true, "pkexec": true,
	}

	transparentWrappers = map[string]bool{
		"env": true, "nohup": true, "time": true, "nice": true, "ionice": true,
		"command": true, "builtin": true, "timeout": true, "gtimeout": true,
	}

	shellInterpreters = map[string]bool{
		"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
	}

	codeInterpreters = map[string]bool{
		"python": true, "python3": true, "node": true, "deno": true, "bun": true,
		"ruby": true, "perl": true, "php": true, "lua": true, "osascript": true,
	}

	networkFetchers = map[string]bool{
		"curl": true, "wget": true, "http": true, "xh": true, "fetch": true,
	}

	sensitivePathPrefixes = []string{
		"/etc/", "/usr/", "/bin/", "/sbin/", "/System/", "/Library/", "/boot/", "/dev/",
		".ssh", "authorized_keys", ".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".aws",
		".git/hooks", ".git/config",
	}
)

// Policy extends the built-in rules from configuration. It can only ever
// lift a binary that is otherwise UNKNOWN (never a known, wrapper, interpreter
// or path-qualified one) to READ_ONLY, and add protected paths that make
// redirects DESTRUCTIVE. It cannot lower any built-in tier or hard block.
type Policy struct {
	ReadOnlyTools  []string // user-trusted: UNKNOWN -> READ_ONLY
	PromptTools    []string // repo-declared: UNKNOWN -> MUTATING ([y/N], blocked in read-only mode)
	ProtectedPaths []string
}

// undeclarable names run other commands, open remote shells or change
// infrastructure, so their arguments decide the risk. No configuration may
// declare them read-only. The list cannot be complete, which is why
// repository-declared tools are only ever lowered to a [y/N] prompt.
var undeclarable = map[string]bool{
	"ssh": true, "scp": true, "sftp": true, "rsync": true, "mosh": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "telnet": true, "ftp": true, "busybox": true, "toybox": true, "setsid": true, "stdbuf": true,
	"unbuffer": true, "chroot": true, "flock": true, "watch": true, "parallel": true, "npx": true, "bunx": true,
	"pnpx": true, "pnpm": true, "yarn": true, "bun": true, "deno": true, "terraform": true, "tofu": true,
	"pulumi": true, "ansible": true, "ansible-playbook": true, "salt": true, "helm": true, "systemd-run": true,
	"runuser": true, "unshare": true, "nsenter": true, "firejail": true, "taskset": true, "chrt": true,
	"script": true, "expect": true, "tmux": true, "screen": true, "at": true, "batch": true, "crontab": true,
	"just": true, "task": true, "invoke": true, "fab": true, "docker-compose": true, "vagrant": true,
	"gcloud": true, "aws": true, "az": true, "psql": true, "mysql": true, "sqlite3": true, "redis-cli": true,
	"mongo": true, "mongosh": true, "su": true, "doas": true, "pkexec": true, "env": true, "xargs": true,
}

// CanDeclareReadOnly reports whether configuration may declare name a
// read-only tool: a bare name the built-in rules do not know and that is
// not a command runner, remote shell or infrastructure tool.
func CanDeclareReadOnly(name string) error {
	if undeclarable[name] {
		return fmt.Errorf("%q runs other commands or remote shells; its arguments decide the risk", name)
	}
	v := Analyze(name, false)
	if v.RiskTier != RiskUnknownEscalated || !slices.Contains(v.Reasons, "Unknown binary not in allowlist: "+name) {
		return fmt.Errorf("cannot redefine built-in binary %q (%s)", name, v.RiskTier)
	}
	return nil
}

type analyzer struct {
	policy Policy
	// Count occurrences, even when the same binary appeared in a previous pipeline.
	sources, interpreters int
	tier                  RiskTier
	hardBlock             bool
	binaries              []string
	binarySeen            map[string]bool
	hazards               []string
	hazardSeen            map[string]bool
	reasons               []string
	reasonSeen            map[string]bool
}

func newAnalyzer() *analyzer {
	return &analyzer{
		tier:       RiskReadOnly,
		binarySeen: make(map[string]bool),
		hazardSeen: make(map[string]bool),
		reasonSeen: make(map[string]bool),
	}
}

func (a *analyzer) escalate(t RiskTier, reason string) {
	if tierRank(t) > tierRank(a.tier) {
		a.tier = t
	}
	a.addReason(reason)
}

func (a *analyzer) addBinary(b string) {
	if networkFetchers[b] || b == "base64" {
		a.sources++
	}
	if shellInterpreters[b] || codeInterpreters[b] {
		a.interpreters++
	}
	if b == "" || a.binarySeen[b] {
		return
	}
	a.binarySeen[b] = true
	a.binaries = append(a.binaries, b)
}

func (a *analyzer) addHazard(h string) {
	if h == "" || a.hazardSeen[h] {
		return
	}
	a.hazardSeen[h] = true
	a.hazards = append(a.hazards, h)
}

func (a *analyzer) addReason(r string) {
	if r == "" || a.reasonSeen[r] {
		return
	}
	a.reasonSeen[r] = true
	a.reasons = append(a.reasons, r)
}

// Analyze parses a shell command into an AST and computes a deterministic SafetyVerdict.
func Analyze(cmd string, readOnlyMode bool) SafetyVerdict {
	return AnalyzeWithPolicy(cmd, readOnlyMode, Policy{})
}

// AnalyzeWithPolicy is Analyze with configuration extensions applied.
func AnalyzeWithPolicy(cmd string, readOnlyMode bool, p Policy) SafetyVerdict {
	a := newAnalyzer()
	a.policy = p
	// Parse exactly what would run. Unicode whitespace is not shell
	// whitespace and trimming a trailing newline can alter a here-document.
	if !utf8.ValidString(cmd) || strings.IndexByte(cmd, 0) >= 0 {
		a.addHazard("parse_error")
		a.escalate(RiskUnknownEscalated, "Invalid shell input encoding")
	}
	a.parseAndWalk(cmd, 0)
	if len(a.binaries) == 0 && a.tier == RiskReadOnly {
		a.escalate(RiskUnknownEscalated, "No executable identified")
	}
	return a.finalize(readOnlyMode)
}

func (a *analyzer) parseAndWalk(cmd string, depth int) {
	if depth > 4 {
		a.addHazard("parse_error")
		a.escalate(RiskUnknownEscalated, "Nested shell evaluation exceeded max depth")
		return
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		a.addHazard("parse_error")
		a.escalate(RiskUnknownEscalated, "Unparseable shell syntax (fail-closed): "+err.Error())
		// A shell executes the statements before a syntax error. Analyze
		// every statement that parsed, so trailing junk can never lift a
		// hard block or lower the tier of what would actually run first.
		_ = syntax.NewParser(syntax.Variant(syntax.LangBash)).Stmts(strings.NewReader(cmd), func(s *syntax.Stmt) bool {
			a.walk(s, depth)
			return true
		})
		return
	}

	a.walk(file, depth)
}

func (a *analyzer) walk(root syntax.Node, depth int) {
	syntax.Walk(root, func(node syntax.Node) bool {
		if node == nil {
			return false
		}
		switch n := node.(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				// Use the same recursive classification for wrapped and direct
				// commands. Each subtree is visited only once.
				before := a.sources
				a.walk(n.X, depth)
				hasSource := a.sources > before
				sinks := a.interpreters
				a.walk(n.Y, depth)
				if hasSource && a.interpreters > sinks {
					a.addHazard("network_pipe_to_shell")
					a.hardBlock = true
					a.escalate(RiskDestructive, "Piping network or encoded output to an interpreter is hard-blocked")
				}
				return false
			}
		case *syntax.CoprocClause, *syntax.FuncDecl, *syntax.LetClause, *syntax.ArithmCmd:
			a.escalate(RiskUnknownEscalated, "Unsupported shell construct")
		case *syntax.ArithmExp:
			if !arithmeticConstant(n.X) {
				a.addHazard("arithmetic_eval")
				a.escalate(RiskUnknownEscalated, "Arithmetic expression references variables that can evaluate hidden shell code")
			}
		case *syntax.ParamExp:
			if n.Exp != nil && n.Exp.Op == syntax.OtherParamOps {
				op := wordLiteral(n.Exp.Word)
				if op == "P" || op == "" {
					a.addHazard("param_prompt_expansion")
					a.escalate(RiskDestructive, "Prompt expansion can execute embedded command substitutions")
				}
			}
			if n.Index != nil && !arithmeticIndexSafe(n.Index) {
				a.addHazard("arithmetic_eval")
				a.escalate(RiskUnknownEscalated, "Parameter array subscript can evaluate hidden shell code")
			}
		case *syntax.Assign:
			if n.Index != nil && !arithmeticIndexSafe(n.Index) {
				a.addHazard("arithmetic_eval")
				a.escalate(RiskUnknownEscalated, "Array subscript can evaluate hidden shell code")
			}
		case *syntax.Redirect:
			a.inspectRedirect(n)
		case *syntax.CmdSubst:
			a.addHazard("command_substitution")
			a.escalate(RiskDestructive, "Command substitution $(...) / backticks detected")
		case *syntax.ProcSubst:
			a.addHazard("process_substitution")
			a.escalate(RiskDestructive, "Process substitution <(...) / >(...) detected")
		case *syntax.DeclClause:
			// export/declare/local/readonly/typeset NAME=value persists the
			// override for every later command in the same shell.
			a.inspectDeclClause(n)
		case *syntax.CallExpr:
			a.inspectCallExpr(n, depth)
		}
		return true
	})
}

// inspectDeclClause covers both parsed NAME=value assignments and naked
// declaration arguments, which the shell parses at run time (including array
// subscripts that evaluate command substitutions).
func (a *analyzer) inspectDeclClause(n *syntax.DeclClause) {
	for _, as := range n.Args {
		if as.Name != nil {
			a.checkEnvAssign(as.Name.Value + "=")
			continue
		}
		if !as.Naked || as.Value == nil {
			continue
		}
		text := wordText(as.Value)
		val := wordLiteral(as.Value)
		if val == "" {
			if text != "''" && text != "\"\"" {
				a.addHazard("arithmetic_eval")
				a.escalate(RiskUnknownEscalated, "Dynamic declaration argument can evaluate hidden shell code")
			}
			continue
		}
		if strings.HasPrefix(val, "-") {
			continue // declaration options such as -a, -x, -r
		}
		eq := strings.IndexByte(val, '=')
		nameHasSubscript := eq > 0 && strings.Contains(val[:eq], "[")
		hiddenEval := strings.Contains(val, "$(") || strings.Contains(val, "`") || nameHasSubscript
		if nameHasSubscript {
			a.addHazard("arithmetic_eval")
		}
		if hiddenEval {
			a.addHazard("arithmetic_eval")
			a.escalate(RiskUnknownEscalated, "Declaration argument can evaluate hidden shell code")
		}
		if eq > 0 {
			a.checkEnvAssign(val)
		}
	}
}

func (a *analyzer) inspectRedirect(r *syntax.Redirect) {
	switch r.Op {
	case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		a.addHazard("heredoc_redirect")
		return
	case syntax.RdrIn:
		// Input redirection (< file) is read-only.
		return
	case syntax.DplOut:
		// Allow fd-to-fd merges like 2>&1.
		target := wordLiteral(r.Word)
		if target == "1" || target == "2" || target == "&1" || target == "&2" {
			return
		}
	}

	// Output redirections: >, >>, >|, &>, &>>, <>
	target := wordLiteral(r.Word)
	if target == "" {
		a.addHazard("file_redirect")
		a.escalate(RiskUnknownEscalated, "Output redirection target cannot be resolved statically")
		return
	}
	if target == "/dev/null" {
		return
	}

	a.addHazard("file_redirect")
	if isSensitivePath(target) || a.protectedByPolicy(target) {
		a.escalate(RiskDestructive, "Output redirection targets sensitive path: "+target)
	} else {
		a.escalate(RiskMutating, "Output redirection writes to file: "+target)
	}
}

func (a *analyzer) inspectCallExpr(call *syntax.CallExpr, depth int) {
	// Prefix assignments (NAME=value cmd, or a bare NAME=value statement)
	// can change which code runs.
	for _, as := range call.Assigns {
		if as.Name != nil {
			a.checkEnvAssign(as.Name.Value + "=")
		}
	}
	if len(call.Args) == 0 {
		return
	}

	rawArgs := make([]string, len(call.Args))
	rawLits := make([]string, len(call.Args))
	for i, w := range call.Args {
		rawLits[i] = wordLiteral(w)
		rawArgs[i] = rawLits[i]
		if rawArgs[i] == "" {
			rawArgs[i] = wordText(w)
		}
	}

	a.classifyCommandTokens(rawArgs, rawLits, depth)
}

func (a *analyzer) classifyCommandTokens(args []string, lits []string, depth int) {
	if depth > 4 {
		a.addHazard("parse_error")
		a.escalate(RiskUnknownEscalated, "Wrapper nesting exceeded max depth")
		return
	}
	if len(args) == 0 {
		return
	}

	// Dynamic command name (e.g. $CMD arg or $(...) arg) -> fail-closed.
	if lits[0] == "" {
		a.addHazard("dynamic_command_name")
		a.escalate(RiskUnknownEscalated, "Dynamic command name cannot be statically verified: "+args[0])
		return
	}

	bin := normalizeBinary(lits[0])
	a.addBinary(bin)
	if strings.Contains(lits[0], "/") && !trustedBinaryPath(lits[0]) && !destructiveBinaries[bin] {
		a.escalate(RiskUnknownEscalated, "Executable outside standard binary directories")
	}
	restArgs := args[1:]
	restLits := lits[1:]
	a.checkArgumentTraps(bin, restArgs, restLits)

	// 1. Eval / source / dot
	if bin == "eval" || bin == "source" || bin == "." || bin == "exec" {
		a.addHazard("dynamic_command_name")
		a.escalate(RiskUnknownEscalated, "Dynamic shell execution via "+bin+" is escalated")
		return
	}

	// 2. Privilege escalation wrappers (sudo, doas, su)
	if privilegeWrappers[bin] {
		a.addHazard("privilege_escalation")
		a.addHazard("wrapper_unwrap")
		a.escalate(RiskDestructive, "Privilege escalation via "+bin)
		if bin == "su" {
			for i := 0; i < len(restArgs); i++ {
				raw, lit := restArgs[i], restLits[i]
				if lit == "" && raw != "''" && raw != "\"\"" {
					a.addHazard("dynamic_command_name")
					a.escalate(RiskUnknownEscalated, "Dynamic su argument cannot be verified")
					return
				}
				switch {
				case raw == "-c" || raw == "--command":
					a.inspectScript(restLits, i+1, depth)
					return
				case strings.HasPrefix(raw, "--command="):
					a.parseAndWalk(strings.TrimPrefix(lit, "--command="), depth+1)
					return
				case strings.HasPrefix(raw, "-") && !strings.HasPrefix(raw, "--"):
					// Short option clusters may attach the command (-cCMD,
					// -lcCMD) or take it from the next argument (-lc CMD).
					// Value-taking options (-s, -g, -G) consume the rest of
					// the cluster, so only inspect 'c' before one of those.
					opts := strings.TrimPrefix(lit, "-")
					for j := 0; j < len(opts); j++ {
						switch opts[j] {
						case 'c':
							if script := opts[j+1:]; script != "" {
								a.parseAndWalk(script, depth+1)
							} else {
								a.inspectScript(restLits, i+1, depth)
							}
							return
						case 's', 'g', 'G':
							if j+1 == len(opts) {
								i++ // consumes the next argument
							}
							j = len(opts)
						}
					}
				}
			}
			return // A username is not an executable.
		}
		idx := skipFlagsAndAssigns(restArgs, bin)
		if idx < len(restArgs) {
			a.classifyCommandTokens(restArgs[idx:], restLits[idx:], depth+1)
		}
		return
	}

	// 3. Transparent wrappers (env, nohup, time, nice, timeout, command)
	if transparentWrappers[bin] {
		a.addHazard("wrapper_unwrap")
		idx := skipFlagsAndAssigns(restArgs, bin)
		if bin == "env" {
			for _, arg := range restArgs[:idx] {
				if strings.HasPrefix(arg, "-S") || strings.HasPrefix(arg, "--split-string") {
					a.escalate(RiskUnknownEscalated, "env split-string can construct another command")
					a.hardBlock = true
					return
				}
			}
			// Literal assignments were checked by checkArgumentTraps; a
			// dynamic value (env LD_PRELOAD=$X ls) still sets the variable.
			for i, arg := range restArgs[:idx] {
				if !strings.Contains(arg, "=") || strings.HasPrefix(arg, "-") {
					continue
				}
				if i < len(restLits) && restLits[i] != "" {
					continue
				}
				a.checkDynamicEnvAssign(arg)
			}
		}
		if idx < len(restArgs) {
			a.classifyCommandTokens(restArgs[idx:], restLits[idx:], depth+1)
		}
		return
	}

	// 4. Nested shell interpreters (sh -c "...", bash -c "...")
	if shellInterpreters[bin] {
		a.addHazard("wrapper_unwrap")
		hasC := false
		for i := 0; i < len(restArgs); i++ {
			flag, raw := restLits[i], restArgs[i]
			if flag == "" {
				if hasC {
					a.inspectScript(restLits, i, depth)
					return
				}
				a.escalate(RiskUnknownEscalated, "Dynamic shell argument")
				return
			}
			if raw == "--" {
				if hasC {
					a.inspectScript(restLits, i+1, depth)
					return
				}
				break
			}
			if !strings.HasPrefix(raw, "-") && !strings.HasPrefix(raw, "+") {
				if hasC {
					a.inspectScript(restLits, i, depth)
					return
				}
				break
			}
			if strings.HasPrefix(raw, "--") {
				if shellOptionTakesValue(raw) {
					i++
				}
				continue
			}
			// Option clusters may mix letters and value-taking options
			// (-co option, -oc option). o/O always consume the next
			// argument, and the command string is the first operand once
			// -c has been seen anywhere in the options.
			for _, opt := range raw[1:] {
				switch opt {
				case 'c':
					hasC = true
				case 'o', 'O':
					if i+1 < len(restArgs) {
						i++
					}
				}
			}
		}
		if hasC {
			a.inspectScript(restLits, len(restLits), depth)
			return
		}
		a.escalate(RiskMutating, "Invoking shell interpreter "+bin)
		return
	}

	// 5. xargs unwrapping
	if bin == "xargs" {
		a.addHazard("wrapper_unwrap")
		idx := skipFlagsAndAssigns(restArgs, "xargs")
		if idx < len(restArgs) {
			a.classifyCommandTokens(restArgs[idx:], restLits[idx:], depth+1)
		} else {
			a.escalate(RiskReadOnly, "xargs defaults to echo")
		}
		return
	}

	// 6. find (-delete, -exec, -execdir, -ok)
	if bin == "find" {
		a.classifyFind(restArgs, restLits, depth)
		return
	}

	// 7. Subcommand-aware tools
	switch bin {
	case "awk", "gawk", "sed", "curl", "base64", "find", "date", "tree", "rg", "fd", "yq",
		"bat", "batcat", "ncdu", "xxd", "dust", "zless", "rsync", "ip", "ifconfig", "sysctl", "ag",
		"sort", "uniq", "git", "file", "ss", "history", "less", "more":
		for i, lit := range restLits {
			if lit == "" && restArgs[i] != "''" && restArgs[i] != "\"\"" {
				a.escalate(RiskUnknownEscalated, "Dynamic flags or script cannot be verified for "+bin)
				break
			}
		}
	}
	switch bin {
	case "rsync":
		for _, arg := range restLits {
			if arg == "--" {
				break
			}
			if arg == "--delete" || strings.HasPrefix(arg, "--delete-") || arg == "--del" || arg == "--remove-source-files" {
				a.addHazard("destructive_flag")
				a.escalate(RiskDestructive, "rsync can delete files: "+arg)
				return
			}
		}
		a.escalate(RiskMutating, "Mutating command: rsync")
		return
	case "sort":
		if hasShortOrLongFlag(restArgs, 0, "--compress-program") {
			a.addHazard("sort_compress_program")
			a.escalate(RiskUnknownEscalated, "sort --compress-program runs an arbitrary program")
		}
		if hasShortOrLongFlag(restArgs, 'o', "--output") {
			a.escalate(RiskMutating, "sort writes to an output file")
		}
		return
	case "base64":
		if hasShortOrLongFlag(restArgs, 'o', "--output") {
			a.escalate(RiskMutating, "base64 writes to an output file")
		}
		return
	case "ip":
		a.classifyIP(restArgs, restLits, depth)
		return
	case "ifconfig":
		a.classifyIfconfig(restArgs)
		return
	case "sysctl":
		a.classifySysctl(restArgs)
		return
	case "git":
		a.classifyGit(restArgs)
		return
	case "docker", "podman":
		a.classifyDocker(bin, restArgs)
		return
	case "kubectl":
		a.classifyKubectl(restArgs)
		return
	case "sed":
		a.classifySed(restArgs, restLits)
		return
	case "awk", "gawk":
		joined := strings.Join(restArgs, " ")
		if awkSystem.MatchString(joined) {
			a.escalate(RiskDestructive, "awk contains system() execution")
		} else if strings.ContainsAny(joined, ">|") || hasShortOrLongFlag(restArgs, 'f', "--file") {
			a.escalate(RiskMutating, "awk can write files or start subprocesses")
		}
		return
	case "curl", "wget":
		a.classifyNetworkFetcher(bin, restArgs)
		return
	}

	// 8. Code interpreters (python -c, node -e, etc.)
	if codeInterpreters[bin] {
		a.escalate(RiskMutating, "Inline or scripted execution via "+bin+" cannot be statically verified as read-only")
		return
	}

	// 9. Direct capability lookup
	if destructiveBinaries[bin] {
		if hasDestructiveFlags(bin, restArgs) {
			a.addHazard("destructive_flag")
		}
		a.escalate(RiskDestructive, "Destructive command: "+bin)
		return
	}
	if mutatingBinaries[bin] {
		if target := a.sensitiveWriteTarget(bin, restLits); target != "" {
			a.escalate(RiskDestructive, bin+" writes to sensitive path: "+target)
			return
		}
		a.escalate(RiskMutating, "Mutating command: "+bin)
		return
	}
	if readOnlyBinaries[bin] {
		return
	}

	// 10. Configured read-only tool: only a bare name that matched nothing
	// above. Path-qualified names were already escalated and stay so.
	if !strings.Contains(lits[0], "/") && !undeclarable[bin] {
		if slices.Contains(a.policy.ReadOnlyTools, bin) {
			a.addReason("Read-only by user configuration: " + bin)
			return
		}
		if slices.Contains(a.policy.PromptTools, bin) {
			a.escalate(RiskMutating, "Declared read-only only by repository .parry.yaml: "+bin)
			return
		}
	}

	// 11. Unknown binary -> fail-closed
	a.escalate(RiskUnknownEscalated, "Unknown binary not in allowlist: "+bin)
}

func (a *analyzer) classifyFind(args []string, lits []string, depth int) {
	for i := range args {
		if lits[i] == "" && args[i] != "''" && args[i] != "\"\"" {
			a.escalate(RiskUnknownEscalated, "Dynamic flags or paths cannot be verified for find")
		}
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			a.escalate(RiskMutating, "find writes matches to a file")
		}
		if arg == "-delete" {
			a.addHazard("destructive_flag")
			a.escalate(RiskDestructive, "find -delete removes matched files")
		}
		if arg == "-exec" || arg == "-execdir" || arg == "-ok" || arg == "-okdir" {
			a.addHazard("wrapper_unwrap")
			end := i + 1
			for end < len(args) && args[end] != ";" && (args[end] != "+" || args[end-1] != "{}") {
				end++
			}
			if i+1 < end {
				a.classifyCommandTokens(args[i+1:end], lits[i+1:end], depth+1)
			} else {
				a.escalate(RiskUnknownEscalated, "Missing find command")
			}
			i = end
		}
	}
}

func (a *analyzer) classifyGit(args []string) {
	for len(args) >= 2 && (args[0] == "-C" || args[0] == "--git-dir" || args[0] == "--work-tree") {
		args = args[2:]
	}
	// --exec-path points git at another directory of git-* helpers, which is
	// arbitrary code execution even for read verbs.
	for _, arg := range args {
		if arg == "--exec-path" || strings.HasPrefix(arg, "--exec-path=") {
			a.addHazard("git_exec_path")
			a.escalate(RiskUnknownEscalated, "git --exec-path can run arbitrary programs")
			break
		}
	}
	// Config overrides before the subcommand (core.pager, core.fsmonitor,
	// alias.x=!cmd ...) can run arbitrary commands even for "read" verbs.
	for _, arg := range args {
		if arg == "-c" || arg == "--config-env" || strings.HasPrefix(arg, "--config-env=") || (strings.HasPrefix(arg, "-c") && len(arg) > 2 && !strings.HasPrefix(arg, "--")) {
			a.addHazard("git_config_override")
			a.escalate(RiskUnknownEscalated, "git configuration override can run arbitrary commands")
			break
		}
		if !strings.HasPrefix(arg, "-") {
			break // reached the subcommand
		}
	}
	if hasShortOrLongFlag(args, 0, "--output") {
		a.escalate(RiskMutating, "git writes output to a file")
	}
	sub := firstSubcommand(args)
	switch sub {
	case "", "status", "log", "diff", "show", "rev-parse", "describe", "ls-files", "blame", "shortlog", "config":
		// --ext-diff and --textconv run programs named by repository
		// configuration (.git/config, .gitattributes), i.e. by the repo.
		if hasShortOrLongFlag(args, 0, "--ext-diff") || hasShortOrLongFlag(args, 0, "--textconv") {
			a.addHazard("git_external_diff")
			a.escalate(RiskUnknownEscalated, "git can run an external diff program")
		}
		if sub == "config" && (hasShortOrLongFlag(args, 0, "--global") || hasShortOrLongFlag(args, 0, "--unset") || len(args) > 2) {
			a.escalate(RiskMutating, "git config may modify git configuration")
		}
		return
	case "branch":
		if hasShortOrLongFlag(args, 'D', "--delete") || hasShortOrLongFlag(args, 'd', "") {
			a.addHazard("destructive_flag")
			a.escalate(RiskDestructive, "git branch deletion")
		} else if len(args) > 1 && !hasShortOrLongFlag(args, 'l', "--list") {
			a.escalate(RiskMutating, "git branch may change refs")
		}
		return
	case "reset":
		if hasShortOrLongFlag(args, 0, "--hard") {
			a.addHazard("destructive_flag")
			a.escalate(RiskDestructive, "git reset --hard discards uncommitted work")
		} else {
			a.escalate(RiskMutating, "git reset modifies index/HEAD")
		}
	case "clean":
		a.addHazard("destructive_flag")
		a.escalate(RiskDestructive, "git clean deletes untracked files")
	case "push":
		if hasShortOrLongFlag(args, 'f', "--force") || hasShortOrLongFlag(args, 0, "--force-with-lease") {
			a.addHazard("destructive_flag")
			a.escalate(RiskDestructive, "git push --force rewrites remote history")
		} else {
			a.escalate(RiskMutating, "git push updates remote repository")
		}
	default:
		a.escalate(RiskMutating, "git "+sub+" modifies repository state")
	}
}

func (a *analyzer) classifyDocker(bin string, args []string) {
	sub := firstSubcommand(args)
	switch sub {
	case "", "ps", "images", "logs", "stats", "inspect", "version", "info", "top", "port", "history":
		return
	case "rm", "rmi", "kill":
		a.addHazard("destructive_flag")
		a.escalate(RiskDestructive, bin+" "+sub+" permanently removes or kills resources")
	case "system", "volume", "image", "container", "network":
		// Check second-level subcommand (e.g., docker system prune, docker volume rm)
		second := nthSubcommand(args, 2)
		switch second {
		case "ls", "list", "inspect", "df":
			return
		case "prune", "rm", "remove":
			a.addHazard("destructive_flag")
			a.escalate(RiskDestructive, bin+" "+sub+" "+second+" removes resources")
		default:
			a.escalate(RiskMutating, bin+" "+sub+" "+second)
		}
	default:
		a.escalate(RiskMutating, bin+" "+sub+" mutates container state")
	}
}

func (a *analyzer) classifyKubectl(args []string) {
	for len(args) >= 2 && (args[0] == "-n" || args[0] == "--namespace" || args[0] == "--context" || args[0] == "--kubeconfig") {
		args = args[2:]
	}
	sub := firstSubcommand(args)
	switch sub {
	case "", "get", "describe", "logs", "top", "explain", "version", "cluster-info":
		return
	case "config":
		switch nthSubcommand(args, 2) {
		case "view", "current-context", "get-contexts", "get-clusters", "get-users":
			return
		default:
			a.escalate(RiskMutating, "kubectl config may modify the active configuration")
		}
	case "delete", "drain", "cordon", "taint":
		a.addHazard("destructive_flag")
		a.escalate(RiskDestructive, "kubectl "+sub+" alters or deletes cluster resources")
	default:
		a.escalate(RiskMutating, "kubectl "+sub+" mutates cluster state")
	}
}

func (a *analyzer) classifyNetworkFetcher(bin string, args []string) {
	if bin == "wget" {
		a.escalate(RiskMutating, "wget saves downloads to disk by default")
		return
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "--data-") || strings.HasPrefix(arg, "--form") || strings.HasPrefix(arg, "--json") {
			a.escalate(RiskMutating, "curl sends request data")
			return
		}
	}
	if hasShortOrLongFlag(args, 'o', "--output") ||
		hasShortOrLongFlag(args, 'T', "--upload-file") ||
		hasShortOrLongFlag(args, 'F', "--form") ||
		hasShortOrLongFlag(args, 'K', "--config") ||
		hasShortOrLongFlag(args, 'D', "--dump-header") ||
		hasShortOrLongFlag(args, 'c', "--cookie-jar") ||
		hasShortOrLongFlag(args, 'O', "--remote-name") ||
		hasShortOrLongFlag(args, 'd', "--data") ||
		hasShortOrLongFlag(args, 'X', "--request") {
		a.escalate(RiskMutating, bin+" writes to disk or sends mutating HTTP request")
	}
}

func (a *analyzer) finalize(readOnlyMode bool) SafetyVerdict {
	policy := PolicyAutoAllow
	blockedRO := false

	switch a.tier {
	case RiskReadOnly:
		policy = PolicyAutoAllow
	case RiskMutating:
		policy = PolicyConfirmYN
	case RiskDestructive, RiskUnknownEscalated:
		policy = PolicyTypeConfirm
	}

	if a.hardBlock {
		policy = PolicyHardBlock
	}

	if readOnlyMode && a.tier != RiskReadOnly {
		blockedRO = true
		policy = PolicyHardBlock
		a.addReason("Blocked because session is locked in --read-only mode")
	}

	return SafetyVerdict{
		RiskTier:              a.tier,
		ApprovalPolicy:        policy,
		ParsedBinaries:        a.binaries,
		DetectedHazards:       a.hazards,
		Reasons:               a.reasons,
		BlockedInReadOnlyMode: blockedRO,
	}
}

func normalizeBinary(raw string) string {
	cleaned := strings.TrimPrefix(raw, "\\")
	return path.Base(cleaned)
}

func trustedBinaryPath(name string) bool {
	switch path.Dir(name) {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin":
		return true
	}
	return false
}

func wordLiteral(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	if lit := w.Lit(); lit != "" && !strings.Contains(lit, "\\") {
		return lit
	}
	// Handle statically quoted strings like 'rm -rf /' or "echo hi" without expansions.
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			for i := 0; i < len(p.Value); i++ {
				if p.Value[i] == '\\' && i+1 < len(p.Value) {
					i++
				}
				sb.WriteByte(p.Value[i])
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				return "" // ANSI-C escapes need a separate decoder.
			}
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if dl, ok := dp.(*syntax.Lit); ok {
					sb.WriteString(dl.Value)
				} else {
					return ""
				}
			}
		default:
			return ""
		}
	}
	return sb.String()
}

func wordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var buf bytes.Buffer
	_ = syntax.NewPrinter().Print(&buf, w)
	return buf.String()
}

var numericArithmetic = regexp.MustCompile(`^(?:[0-9]+|0[xX][0-9a-fA-F]+|[0-9]+#[0-9a-zA-Z@_]+)$`)

// arithmeticConstant reports whether an arithmetic expression contains only
// numeric constants. Any variable reference can recursively evaluate a string
// stored in that variable, including hidden command substitutions, so
// references are escalated instead.
func arithmeticConstant(expr syntax.ArithmExpr) bool {
	if expr == nil {
		return true
	}
	switch e := expr.(type) {
	case *syntax.BinaryArithm:
		return arithmeticConstant(e.X) && arithmeticConstant(e.Y)
	case *syntax.UnaryArithm:
		return arithmeticConstant(e.X)
	case *syntax.ParenArithm:
		return arithmeticConstant(e.X)
	case *syntax.Word:
		if len(e.Parts) != 1 {
			return false
		}
		lit, ok := e.Parts[0].(*syntax.Lit)
		if !ok {
			return false
		}
		return numericArithmetic.MatchString(strings.TrimSpace(lit.Value))
	default:
		// ParamExp, CmdSubst, ProcSubst and any unknown arithmetic node.
		return false
	}
}

func arithmeticIndexSafe(expr syntax.ArithmExpr) bool {
	if w, ok := expr.(*syntax.Word); ok {
		if lit := wordLiteral(w); lit == "@" || lit == "*" {
			return true // all-elements array expansion does not evaluate math
		}
	}
	return arithmeticConstant(expr)
}

// sensitiveWriteTarget returns a protected path that a file-mutating command
// writes, or "". Copy-style tools only write their destination (the last
// operand or -t DIR), so reading /etc/hosts into a project stays MUTATING.
func (a *analyzer) sensitiveWriteTarget(bin string, args []string) string {
	var targets []string
	switch bin {
	case "cd", "pushd", "popd", "export", "open", "xdg-open", "explorer.exe", "pbcopy", "xclip", "mktemp",
		"brew", "npm", "pnpm", "yarn", "pip", "pip3", "uv", "go", "cargo", "make":
		return ""
	case "cp", "ln", "install", "rsync", "scp":
		var operands []string
		for i := 0; i < len(args); i++ {
			arg := args[i]
			switch {
			case arg == "-t" || arg == "--target-directory":
				if i+1 < len(args) {
					targets = append(targets, args[i+1])
					i++
				}
			case strings.HasPrefix(arg, "--target-directory="):
				targets = append(targets, strings.TrimPrefix(arg, "--target-directory="))
			case !strings.HasPrefix(arg, "-"):
				operands = append(operands, arg)
			}
		}
		if len(operands) > 0 {
			targets = append(targets, operands[len(operands)-1])
		}
	default:
		// mkdir, touch, tee, mv (moving a key away is destructive too), ...
		for _, arg := range args {
			if !strings.HasPrefix(arg, "-") {
				targets = append(targets, arg)
			}
		}
	}
	for _, t := range targets {
		if t != "" && (isSensitivePath(t) || a.protectedByPolicy(t)) {
			return t
		}
	}
	return ""
}

func isSensitivePath(target string) bool {
	target = path.Clean(target)
	for _, prefix := range sensitivePathPrefixes {
		if strings.Contains(target, prefix) {
			return true
		}
	}
	return false
}

func skipFlagsAndAssigns(args []string, wrapper string) int {
	// Options are wrapper-specific. For example sudo -n takes no argument,
	// whereas nice -n and xargs -n each consume one.
	timeout := wrapper == "timeout" || wrapper == "gtimeout"
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if strings.HasPrefix(arg, "-") {
			i++
			if takesValue(wrapper, arg) && i < len(args) {
				i++
			}
			continue
		}
		if (wrapper == "env" || wrapper == "sudo") && strings.IndexByte(arg, '=') > 0 {
			i++
			continue
		}
		break
	}
	if timeout && i < len(args) {
		i++
	}
	return i
}

func takesValue(wrapper, flag string) bool {
	var options string
	switch wrapper {
	case "sudo", "doas":
		options = "-u --user -g --group -C -h -p -r -t -D"
	case "pkexec":
		options = "--user"
	case "nice", "ionice":
		options = "-n --adjustment -c --class"
	case "env":
		options = "-u --unset -C --chdir -a --argv0"
	case "timeout", "gtimeout":
		options = "-s --signal -k --kill-after"
	case "xargs":
		options = "-n -I -P -L -J -d -s -E -a --max-args --max-procs --max-lines --max-chars --delimiter --arg-file"
	}
	return slices.Contains(strings.Fields(options), flag)
}

func (a *analyzer) inspectScript(lits []string, idx, depth int) {
	if idx >= len(lits) || lits[idx] == "" {
		a.addHazard("dynamic_command_name")
		a.escalate(RiskUnknownEscalated, "Missing or dynamic shell script")
		return
	}
	a.parseAndWalk(lits[idx], depth+1)
}

func firstSubcommand(args []string) string {
	return nthSubcommand(args, 1)
}

func nthSubcommand(args []string, n int) string {
	found := 0
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		found++
		if found == n {
			return arg
		}
	}
	return ""
}

func hasShortOrLongFlag(args []string, short byte, long string) bool {
	for _, arg := range args {
		if long != "" && (arg == long || strings.HasPrefix(arg, long+"=")) {
			return true
		}
		if short != 0 && strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
			if strings.IndexByte(arg[1:], short) >= 0 {
				return true
			}
		}
	}
	return false
}

func hasDestructiveFlags(bin string, args []string) bool {
	switch bin {
	case "rm":
		return hasShortOrLongFlag(args, 'r', "--recursive") ||
			hasShortOrLongFlag(args, 'R', "") ||
			hasShortOrLongFlag(args, 'f', "--force")
	case "kill":
		return hasShortOrLongFlag(args, '9', "--signal")
	default:
		return false
	}
}

func (a *analyzer) protectedByPolicy(target string) bool {
	target = path.Clean(target)
	for _, p := range a.policy.ProtectedPaths {
		if p = path.Clean(p); p != "." && p != "" && strings.Contains(target, p) {
			return true
		}
	}
	return false
}

// execEnv names environment variables that decide which code runs: library
// injection, PATH hijacking, shell start-up files, and tool hooks such as
// pagers, editors and git's external commands.
var execEnv = map[string]bool{
	"PATH": true, "LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "LD_AUDIT": true,
	"DYLD_INSERT_LIBRARIES": true, "DYLD_LIBRARY_PATH": true, "DYLD_FRAMEWORK_PATH": true,
	"BASH_ENV": true, "ENV": true, "SHELLOPTS": true, "BASHOPTS": true, "PROMPT_COMMAND": true,
	"PS4": true, "PAGER": true, "MANPAGER": true, "GIT_PAGER": true,
	"EDITOR": true, "VISUAL": true, "GIT_EDITOR": true, "GIT_SEQUENCE_EDITOR": true,
	"GIT_SSH": true, "GIT_SSH_COMMAND": true, "GIT_EXTERNAL_DIFF": true, "GIT_EXEC_PATH": true,
	"GIT_ASKPASS": true, "SSH_ASKPASS": true, "GIT_PROXY_COMMAND": true, "LESSOPEN": true,
	"LESSCLOSE": true, "PERL5OPT": true, "PERL5LIB": true, "PYTHONSTARTUP": true,
	"BAT_PAGER": true, "BAT_CONFIG_PATH": true, "BAT_OPTS": true, "LESS": true, "GREP": true,
	"PYTHONPATH": true, "NODE_OPTIONS": true, "RUBYOPT": true, "BROWSER": true,
}

// checkEnvAssign escalates NAME=value (or NAME+=value) when NAME changes
// what code runs.
func (a *analyzer) checkEnvAssign(assign string) {
	name, _, ok := strings.Cut(assign, "=")
	if !ok {
		return
	}
	name = strings.TrimSuffix(name, "+")
	if execEnv[name] || strings.HasPrefix(name, "GIT_CONFIG") {
		a.addHazard("exec_env_override")
		a.escalate(RiskUnknownEscalated, "Environment override can change what runs: "+name)
	}
}

// The default browser can delete entries and launch a shell. Only accept
// options with known arity so that a flag value cannot masquerade as -rr.
func (a *analyzer) classifyNCDU(args []string) {
	readFlags := 0
	noDelete, noShell := false, false
	for _, arg := range args {
		switch {
		case arg == "--disable-delete":
			noDelete = true
		case arg == "--disable-shell":
			noShell = true
		case strings.HasPrefix(arg, "-") && strings.Trim(arg[1:], "rxqeL012") == "":
			readFlags += strings.Count(arg, "r")
		case strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, "*?[{"):
			a.escalate(RiskMutating, "ncdu may export files or enable interactive changes")
			return
		}
	}
	if (!noDelete && readFlags < 1) || (!noShell && readFlags < 2) {
		a.escalate(RiskMutating, "ncdu can delete files or start a shell; use -rr for inspection")
	}
}

// xxd stops parsing flags at the first input name. Even a dash-prefixed
// second operand is an output path, and a single glob can produce both.
func (a *analyzer) classifyXXD(args []string) {
	options, input := true, false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case strings.ContainsAny(arg, "*?[{"):
			a.escalate(RiskUnknownEscalated, "xxd expansion can introduce an output file")
			return
		case options && arg == "--":
			options = false
		case options && strings.HasPrefix(arg, "-") && arg != "-":
			switch arg {
			case "-l", "-s", "-c", "-g", "-o", "-n":
				i++
				if i < len(args) && strings.ContainsAny(args[i], "*?[{") {
					a.escalate(RiskUnknownEscalated, "xxd option value may expand")
					return
				}
			case "-r", "-revert", "--revert":
				a.escalate(RiskMutating, "xxd reverse mode may patch a file")
			}
		case input:
			if arg != "-" {
				a.addHazard("file_redirect")
				if isSensitivePath(arg) || a.protectedByPolicy(arg) {
					a.escalate(RiskDestructive, "xxd writes to a sensitive path")
				} else {
					a.escalate(RiskMutating, "xxd writes its output operand")
				}
			}
			return
		default:
			input, options = true, false
		}
	}
}

// checkArgumentTraps covers arguments that turn an otherwise read-only tool
// into code execution or a file write. raws preserves the original spelling
// (so literal empty quotes are not mistaken for dynamic expansions) while
// lits holds the statically resolved text.
func (a *analyzer) checkArgumentTraps(bin string, raws, lits []string) {
	switch bin {
	case "bat", "batcat", "zless", "dust", "rsync":
		// An unqualified glob can turn a filename into a flag. Quoting
		// information is lost during wrapper unwrapping, so fail closed.
		for _, arg := range lits {
			if arg == "--" {
				break
			}
			option, _, _ := strings.Cut(arg, "=")
			if i := strings.IndexAny(option, "*?[{"); i == 0 || (i > 0 && (option[0] == '-' || option[0] == '+')) {
				a.escalate(RiskUnknownEscalated, "Expansion can introduce options for "+bin)
				break
			}
		}
	}
	switch bin {
	case "env", "export", "declare", "typeset", "readonly", "local":
		for _, arg := range lits {
			if strings.Contains(arg, "=") && !strings.HasPrefix(arg, "-") {
				a.checkEnvAssign(arg)
			}
		}
	case "printf":
		if len(lits) == 0 {
			break
		}
		first := lits[0]
		if first == "" {
			if raws[0] != "''" && raws[0] != "\"\"" {
				a.escalate(RiskUnknownEscalated, "Dynamic printf format or options cannot be verified")
			}
			break
		}
		if first == "--" {
			break
		}
		// Bash printf accepts -v var before the format. -v mutates shell
		// variables, and an array subscript is evaluated as arithmetic,
		// including command substitutions hidden in the variable name.
		if strings.HasPrefix(first, "-") {
			a.addHazard("printf_option")
			a.escalate(RiskUnknownEscalated, "printf options or variable assignment cannot be verified")
		}
	case "date":
		// Numeric date operands can set the system clock on GNU and BSD.
		for _, arg := range lits {
			if hasShortOrLongFlag([]string{arg}, 's', "--set") ||
				(len(arg) > 0 && arg[0] >= '0' && arg[0] <= '9') {
				a.escalate(RiskMutating, "date may set the system clock")
				break
			}
		}
	case "tree":
		if hasShortOrLongFlag(lits, 'o', "--output") {
			a.escalate(RiskMutating, "tree can save its listing to disk")
		}
	case "yq":
		if hasShortOrLongFlag(lits, 'i', "--inplace") || hasShortOrLongFlag(lits, 0, "--in-place") || hasShortOrLongFlag(lits, 's', "--split-exp") {
			a.escalate(RiskMutating, "yq may write output files")
		}
	case "rg":
		if hasShortOrLongFlag(lits, 0, "--pre") || hasShortOrLongFlag(lits, 'z', "--search-zip") || hasShortOrLongFlag(lits, 0, "--hostname-bin") {
			a.escalate(RiskUnknownEscalated, "rg can invoke external programs")
		}
	case "ag":
		if hasShortOrLongFlag(lits, 0, "--pager") {
			a.escalate(RiskUnknownEscalated, "ag can invoke a custom pager")
		}
	case "fd":
		if hasShortOrLongFlag(lits, 'x', "--exec") || hasShortOrLongFlag(lits, 'X', "--exec-batch") {
			a.escalate(RiskUnknownEscalated, "fd can execute a command on matches")
		}
	case "bat", "batcat":
		if slices.Contains(lits, "cache") || hasShortOrLongFlag(lits, 0, "--generate-config-file") {
			a.escalate(RiskMutating, "bat can change its cache or configuration")
		}
		if hasShortOrLongFlag(lits, 0, "--pager") || hasShortOrLongFlag(lits, 0, "--lessopen") {
			a.escalate(RiskUnknownEscalated, "bat can invoke a custom pager or preprocessor")
		}
	case "dust":
		if hasShortOrLongFlag(lits, 'j', "--output-json") {
			a.escalate(RiskMutating, "dust may export a JSON file")
		}
	case "ncdu":
		a.classifyNCDU(lits)
	case "xxd":
		a.classifyXXD(lits)
	case "zless", "less", "more":
		if hasShortOrLongFlag(lits, 'o', "--log-file") || hasShortOrLongFlag(lits, 'O', "--LOG-FILE") {
			a.escalate(RiskMutating, "Pager can write a log file")
		}
		// +cmd runs pager commands at start-up; "!" and "|" reach a shell.
		for _, arg := range lits {
			if strings.HasPrefix(arg, "+") && strings.ContainsAny(arg, "!|") {
				a.addHazard("pager_command")
				a.escalate(RiskUnknownEscalated, "Pager start-up command can run a shell")
			}
		}
	case "file":
		if hasShortOrLongFlag(lits, 'C', "--compile") {
			a.escalate(RiskMutating, "file can compile a magic file to disk")
		}
	case "ss":
		if hasShortOrLongFlag(lits, 'K', "--kill") {
			a.addHazard("destructive_flag")
			a.escalate(RiskDestructive, "ss can forcibly close sockets")
		}
		for _, arg := range lits {
			if strings.HasPrefix(arg, "-D") || arg == "--diag" || strings.HasPrefix(arg, "--diag=") {
				a.escalate(RiskMutating, "ss can dump diagnostics to a file")
				break
			}
		}
	case "history":
		for i, arg := range lits {
			if arg == "--" {
				break
			}
			if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") {
				continue
			}
			opts := arg[1:]
			if !strings.ContainsAny(opts, "warncds") {
				continue
			}
			a.escalate(RiskMutating, "history can modify or write shell history")
			if strings.ContainsAny(opts, "wa") {
				target := ""
				if idx := strings.IndexAny(opts, "wa"); idx >= 0 && idx+1 < len(opts) {
					target = opts[idx+1:]
				} else if i+1 < len(lits) {
					target = lits[i+1]
				}
				if target != "" && (isSensitivePath(target) || a.protectedByPolicy(target)) {
					a.escalate(RiskDestructive, "history writes shell history to a sensitive path: "+target)
				}
			}
		}
	case "curl":
		for _, arg := range lits {
			switch {
			case arg == "--remote-name-all",
				arg == "--libcurl", strings.HasPrefix(arg, "--libcurl="),
				arg == "--trace", strings.HasPrefix(arg, "--trace="),
				arg == "--trace-ascii", strings.HasPrefix(arg, "--trace-ascii="),
				arg == "--etag-save", strings.HasPrefix(arg, "--etag-save="),
				arg == "--hsts", strings.HasPrefix(arg, "--hsts="),
				arg == "--alt-svc", strings.HasPrefix(arg, "--alt-svc="),
				arg == "--stderr", strings.HasPrefix(arg, "--stderr="):
				a.escalate(RiskMutating, "curl can write diagnostics, caches or generated code to disk")
			}
			// -w/--write-out can write arbitrary files with %output{file}.
			if strings.Contains(arg, "%output{") {
				a.escalate(RiskMutating, "curl write-out can write files")
			}
		}
	case "uniq":
		// uniq [OPTION]... [INPUT [OUTPUT]]: the second operand is written.
		var operands []string
		for i := 0; i < len(lits); i++ {
			switch arg := lits[i]; {
			case arg == "-f" || arg == "-s" || arg == "-w":
				i++ // option value
			case strings.HasPrefix(arg, "-") && arg != "-":
			default:
				operands = append(operands, arg)
			}
		}
		if len(operands) >= 2 {
			out := operands[1]
			a.addHazard("file_redirect")
			if isSensitivePath(out) || a.protectedByPolicy(out) {
				a.escalate(RiskDestructive, "uniq writes its output operand to a sensitive path: "+out)
			} else {
				a.escalate(RiskMutating, "uniq writes its output operand: "+out)
			}
		}
	}
}
