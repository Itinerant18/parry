package safety

import (
	"bytes"
	"path/filepath"
	"strings"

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
	}

	mutatingBinaries = map[string]bool{
		"mkdir": true, "touch": true, "cp": true, "mv": true, "ln": true, "tee": true,
		"install": true, "tar": true, "unzip": true, "zip": true, "gzip": true, "gunzip": true,
		"rsync": true, "scp": true, "brew": true, "npm": true, "pnpm": true, "yarn": true,
		"pip": true, "pip3": true, "uv": true, "go": true, "cargo": true, "make": true,
		"open": true, "pbcopy": true, "xclip": true, "cd": true, "export": true,
	}

	destructiveBinaries = map[string]bool{
		"rm": true, "rmdir": true, "shred": true, "srm": true, "unlink": true,
		"dd": true, "mkfs": true, "fdisk": true, "diskutil": true, "parted": true,
		"chmod": true, "chown": true, "chgrp": true, "chattr": true,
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
		"~/.ssh", ".ssh/", "~/.zshrc", "~/.bashrc", "~/.bash_profile", "~/.aws",
		".git/hooks", ".git/config",
	}
)

type analyzer struct {
	tier       RiskTier
	hardBlock  bool
	binaries   []string
	binarySeen map[string]bool
	hazards    []string
	hazardSeen map[string]bool
	reasons    []string
	reasonSeen map[string]bool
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
	a := newAnalyzer()
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return a.finalize(readOnlyMode)
	}
	a.parseAndWalk(trimmed, 0)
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
		return
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil {
			return false
		}
		switch n := node.(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				a.checkPipeToShell(n)
			}
		case *syntax.Redirect:
			a.inspectRedirect(n)
		case *syntax.CmdSubst:
			a.addHazard("command_substitution")
			a.escalate(RiskDestructive, "Command substitution $(...) / backticks detected")
		case *syntax.ProcSubst:
			a.addHazard("process_substitution")
			a.escalate(RiskDestructive, "Process substitution <(...) / >(...) detected")
		case *syntax.CallExpr:
			a.inspectCallExpr(n, depth)
		}
		return true
	})
}

func (a *analyzer) checkPipeToShell(bin *syntax.BinaryCmd) {
	leftBins := extractStmtBinaries(bin.X)
	rightBins := extractStmtBinaries(bin.Y)

	hasNetOrDecode := false
	for _, lb := range leftBins {
		if networkFetchers[lb] || lb == "base64" {
			hasNetOrDecode = true
			break
		}
	}
	if !hasNetOrDecode {
		return
	}
	for _, rb := range rightBins {
		if shellInterpreters[rb] || codeInterpreters[rb] {
			a.addHazard("network_pipe_to_shell")
			a.hardBlock = true
			a.escalate(RiskDestructive, "Piping network or encoded output directly into "+rb+" is hard-blocked")
			return
		}
	}
}

func extractStmtBinaries(stmt *syntax.Stmt) []string {
	if stmt == nil {
		return nil
	}
	var out []string
	syntax.Walk(stmt, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			if lit := wordLiteral(call.Args[0]); lit != "" {
				out = append(out, normalizeBinary(lit))
			}
		}
		return true
	})
	return out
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
		target := wordText(r.Word)
		if target == "1" || target == "2" || target == "&1" || target == "&2" {
			return
		}
	}

	// Output redirections: >, >>, >|, &>, &>>, <>
	target := wordText(r.Word)
	if target == "/dev/null" {
		return
	}

	a.addHazard("file_redirect")
	if isSensitivePath(target) {
		a.escalate(RiskDestructive, "Output redirection targets sensitive path: "+target)
	} else {
		a.escalate(RiskMutating, "Output redirection writes to file: "+target)
	}
}

func (a *analyzer) inspectCallExpr(call *syntax.CallExpr, depth int) {
	if len(call.Args) == 0 {
		return
	}

	rawArgs := make([]string, len(call.Args))
	rawLits := make([]string, len(call.Args))
	for i, w := range call.Args {
		rawArgs[i] = wordText(w)
		rawLits[i] = wordLiteral(w)
	}

	a.classifyCommandTokens(rawArgs, rawLits, depth)
}

func (a *analyzer) classifyCommandTokens(args []string, lits []string, depth int) {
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
	restArgs := args[1:]
	restLits := lits[1:]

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
		if idx < len(restArgs) {
			a.classifyCommandTokens(restArgs[idx:], restLits[idx:], depth+1)
		}
		return
	}

	// 4. Nested shell interpreters (sh -c "...", bash -c "...")
	if shellInterpreters[bin] {
		a.addHazard("wrapper_unwrap")
		scriptIdx := findFlagValueIndex(restArgs, "-c")
		if scriptIdx >= 0 && scriptIdx < len(restArgs) {
			if restLits[scriptIdx] != "" {
				a.parseAndWalk(restLits[scriptIdx], depth+1)
			} else {
				a.addHazard("dynamic_command_name")
				a.escalate(RiskUnknownEscalated, "Dynamic script passed to "+bin+" -c")
			}
		} else {
			a.escalate(RiskMutating, "Invoking shell interpreter "+bin)
		}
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
		if hasShortOrLongFlag(restArgs, 'i', "--in-place") {
			a.escalate(RiskMutating, "sed -i modifies files in place")
		}
		return
	case "awk", "gawk":
		joined := strings.Join(restArgs, " ")
		if strings.Contains(joined, "system(") {
			a.escalate(RiskDestructive, "awk contains system() execution")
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
		a.escalate(RiskMutating, "Mutating command: "+bin)
		return
	}
	if readOnlyBinaries[bin] {
		return
	}

	// 10. Unknown binary -> fail-closed
	a.escalate(RiskUnknownEscalated, "Unknown binary not in allowlist: "+bin)
}

func (a *analyzer) classifyFind(args []string, lits []string, depth int) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-delete" {
			a.addHazard("destructive_flag")
			a.escalate(RiskDestructive, "find -delete removes matched files")
		}
		if arg == "-exec" || arg == "-execdir" || arg == "-ok" || arg == "-okdir" {
			a.addHazard("wrapper_unwrap")
			end := i + 1
			for end < len(args) && args[end] != ";" && args[end] != "+" && args[end] != "\\;" {
				end++
			}
			if i+1 < end {
				a.classifyCommandTokens(args[i+1:end], lits[i+1:end], depth+1)
			}
			i = end
		}
	}
}

func (a *analyzer) classifyGit(args []string) {
	sub := firstSubcommand(args)
	switch sub {
	case "", "status", "log", "diff", "show", "rev-parse", "describe", "ls-files", "blame", "shortlog", "config":
		if sub == "config" && (hasShortOrLongFlag(args, 0, "--global") || hasShortOrLongFlag(args, 0, "--unset") || len(args) > 2) {
			a.escalate(RiskMutating, "git config may modify git configuration")
		}
		return
	case "branch":
		if hasShortOrLongFlag(args, 'D', "--delete") || hasShortOrLongFlag(args, 'd', "") {
			a.addHazard("destructive_flag")
			a.escalate(RiskDestructive, "git branch deletion")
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
	sub := firstSubcommand(args)
	switch sub {
	case "", "get", "describe", "logs", "top", "explain", "version", "cluster-info", "config":
		return
	case "delete", "drain", "cordon", "taint":
		a.addHazard("destructive_flag")
		a.escalate(RiskDestructive, "kubectl "+sub+" alters or deletes cluster resources")
	default:
		a.escalate(RiskMutating, "kubectl "+sub+" mutates cluster state")
	}
}

func (a *analyzer) classifyNetworkFetcher(bin string, args []string) {
	if hasShortOrLongFlag(args, 'o', "--output") ||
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
	return filepath.Base(cleaned)
}

func wordLiteral(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	if lit := w.Lit(); lit != "" {
		return lit
	}
	// Handle statically quoted strings like 'rm -rf /' or "echo hi" without expansions.
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			sb.WriteString(p.Value)
		case *syntax.SglQuoted:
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

func isSensitivePath(target string) bool {
	for _, prefix := range sensitivePathPrefixes {
		if strings.HasPrefix(target, prefix) || strings.Contains(target, prefix) {
			return true
		}
	}
	return false
}

func skipFlagsAndAssigns(args []string, wrapper string) int {
	flagsWithValue := map[string]bool{
		"-u": true, "-g": true, "-C": true, "-n": true, "-I": true, "-P": true,
		"-L": true, "-J": true, "-d": true, "-s": true,
	}
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			return i + 1
		}
		if wrapper == "timeout" || wrapper == "gtimeout" {
			// Skip numeric duration argument (e.g., timeout 10s rm -rf foo)
			if !strings.HasPrefix(arg, "-") && len(arg) > 0 && arg[0] >= '0' && arg[0] <= '9' {
				i++
				continue
			}
		}
		if strings.HasPrefix(arg, "-") {
			if flagsWithValue[arg] && i+1 < len(args) {
				i += 2
			} else {
				i++
			}
			continue
		}
		if strings.Contains(arg, "=") && !strings.HasPrefix(arg, "=") {
			i++
			continue
		}
		return i
	}
	return i
}

func findFlagValueIndex(args []string, flag string) int {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == flag {
			return i + 1
		}
	}
	return -1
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
