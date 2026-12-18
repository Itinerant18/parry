package router

import (
	"runtime"
	"strings"
)

// RouteKind classifies how user input should be handled.
type RouteKind string

const (
	RouteBuiltin RouteKind = "builtin"
	RouteShell   RouteKind = "shell"
	RouteAI      RouteKind = "ai"
	// RouteExplain explains a pasted command and never executes it.
	RouteExplain RouteKind = "explain"
)

// Decision is the output of local, sub-millisecond intent routing.
type Decision struct {
	Kind    RouteKind
	Payload string
}

// shellWords are bash builtins, keywords and compound-command starters. A
// line led by one is shell even when the word is also English ("time", "help").
var shellWords = map[string]bool{
	"cd": true, "pwd": true, "export": true, "unset": true, "alias": true,
	"unalias": true, "echo": true, "printf": true, "history": true, "exit": true,
	"clear": true, "true": true, "false": true, "test": true, "[": true,
	"pushd": true, "popd": true, "jobs": true, "fg": true, "bg": true, "umask": true,
	"command": true, "builtin": true, "source": true, ".": true, "read": true, "type": true,
	"wait": true, "eval": true, "exec": true, "set": true, "shift": true, "trap": true, "kill": true,
	// Keywords and compound starters.
	"for": true, "if": true, "while": true, "until": true, "case": true, "select": true,
	"time": true, "coproc": true, "function": true, "[[": true, "((": true, "(": true, "{": true, "!": true,
	// More builtins.
	"declare": true, "local": true, "readonly": true, "typeset": true, "shopt": true,
	"ulimit": true, "dirs": true, "hash": true, "help": true, "logout": true, "disown": true,
	"let": true, "return": true, "break": true, "continue": true, "enable": true, "caller": true,
	"compgen": true, "complete": true, "fc": true, "getopts": true, "mapfile": true, "readarray": true,
	"suspend": true, "times": true,
}

// Classify routes input locally without touching an LLM. It never blocks on
// a slow PATH: once the index from Warm is ready, lookups are map hits;
// before that it falls back to exec.LookPath.
func Classify(raw string) Decision { return classify(raw, true) }

// Preview is Classify for per-keystroke display. It never calls
// exec.LookPath (140-280 ms per miss on WSL with Windows PATH entries), so
// before the index is ready an unknown leading word previews as AI.
func Preview(raw string) Decision { return classify(raw, false) }

func classify(raw string, wait bool) Decision {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Decision{Kind: RouteShell, Payload: ""}
	}

	// Explicit wrapper meta-commands (:ro, :rw, :plan, :audit, :help, :quit)
	if strings.HasPrefix(trimmed, ":") {
		return Decision{Kind: RouteBuiltin, Payload: trimmed}
	}

	// Explain-only prefix (??) must win over the single-? AI prefix.
	if strings.HasPrefix(trimmed, "??") {
		return Decision{Kind: RouteExplain, Payload: strings.TrimSpace(trimmed[2:])}
	}

	// Explicit AI force prefix (?)
	if strings.HasPrefix(trimmed, "?") {
		return Decision{Kind: RouteAI, Payload: strings.TrimSpace(trimmed[1:])}
	}

	// Explicit raw shell force prefix (!). "! cmd" with a space is bash
	// pipeline negation, which the force prefix also covers.
	if strings.HasPrefix(trimmed, "!") {
		return Decision{Kind: RouteShell, Payload: strings.TrimSpace(trimmed[1:])}
	}

	shell := Decision{Kind: RouteShell, Payload: trimmed}
	ai := Decision{Kind: RouteAI, Payload: trimmed}
	// A pasted multi-line block is a script (heredocs, comments, compound
	// commands). Prefix it with ? to ask the AI instead.
	if strings.Contains(trimmed, "\n") {
		return shell
	}
	// A comment and PowerShell's call operator (& .\build.ps1) are shell
	// syntax, never English.
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "& ") {
		return shell
	}
	fields := strings.Fields(trimmed)

	// Handle natural-language "find all ..." vs POSIX "find . -name ..."
	if fields[0] == "find" && len(fields) >= 2 && (isNaturalFindArg(fields[1]) || looksLikeSentence(trimmed, fields)) {
		return ai
	}

	// One word is almost never an English request: typos and aliases (gti,
	// ll, cd..) go to the shell and fail fast with 127 instead of waiting on
	// a model. This also covers compact forms such as ls&&pwd and a=1.
	if len(fields) == 1 {
		return shell
	}
	// Resolve English collisions before flags and PATH, including on hosts
	// that actually have a "where" or "copy" executable.
	switch strings.ToLower(fields[0]) {
	case "replace":
		if runtime.GOOS == "windows" && len(fields) > 3 && strings.EqualFold(fields[2], "with") {
			return ai
		}
	case "where":
		if notProgram[strings.ToLower(fields[1])] {
			return ai
		}
	case "help":
		// help cd, help -d test: shell. help me find ...: English.
		switch strings.ToLower(fields[1]) {
		case "me", "us", "with", "how", "i", "please", "finding", "find", "fixing", "fix", "getting", "making":
			return ai
		}
	case "kill":
		// kill takes PIDs, -signals, %jobs or $vars, never a word.
		if c := fields[1][0]; (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return ai
		}
	case "copy", "move":
		if runtime.GOOS == "windows" && looksLikeSentence(trimmed, fields) {
			return ai
		}
		switch strings.ToLower(fields[1]) {
		case "the", "this", "that", "these", "those", "my", "all", "every":
			return ai
		}
	}

	// Skip leading VAR=val assignments (CGO_ENABLED=0 go build).
	i := 0
	for i < len(fields) && isAssignment(fields[i]) {
		i++
	}
	if i > 0 {
		// English never starts with NAME=value.
		return shell
	}
	word := fields[i]
	if runtime.GOOS == "windows" {
		if isWindowsCommand(word, fields[1:]) {
			return shell
		}
		word = strings.ToLower(word)
		if strings.Contains(word, `\`) {
			return shell
		}
		switch word {
		// PowerShell aliases and CMD builtins have no executable on PATH.
		case "mkdir", "rmdir", "chdir", "copy", "move", "ls", "cat", "rm", "mv", "cp",
			"ni", "ri", "gi", "gc", "mi", "ac", "get-item", "get-process", "write-output", "clear-host",
			"find", "sleep", "cmd", "python", "node", "git", "py":
			return shell
		}
	}
	if strings.HasPrefix(word, "(") || strings.HasPrefix(word, "{") || strings.HasPrefix(word, "[[") {
		return shell
	}
	// The command name ends at the first operator: ls&&pwd, echo>out.
	if j := strings.IndexAny(word, "|&;<>()"); j > 0 {
		word = word[:j]
	}
	if isPathLike(word) || shellWords[word] || fileTools[word] || isWindowsCommand(word, fields[i+1:]) {
		return shell
	}
	// Pipes, lists, substitutions, variables and flags are shell syntax.
	// A bare redirection is not a signal on its own: English such as
	// "save the summary > notes.txt" would run unprompted in [RW] and
	// truncate the file before failing with 127.
	if hasShellSignal(trimmed, fields[i+1:]) {
		return shell
	}
	if onPath(word, wait) {
		return shell
	}

	// Default fallback: treat as plain English for the AI Planner
	return ai
}

// Optional inspection utilities and platform-specific file tools should
// still fail locally when missing from the host's PATH.
var fileTools = map[string]bool{
	"bat": true, "batcat": true, "eza": true, "exa": true, "lsd": true, "dust": true,
	"duf": true, "ncdu": true, "tac": true, "nl": true, "rev": true, "strings": true,
	"hexdump": true, "xxd": true, "od": true, "zcat": true, "gzcat": true, "bzcat": true,
	"xzcat": true, "zless": true, "zgrep": true, "plocate": true, "comm": true,
	"md5sum": true, "sha1sum": true, "sha256sum": true, "shasum": true, "b2sum": true,
	"cksum": true, "getfacl": true, "setfacl": true, "lsattr": true, "bzip2": true,
	"bunzip2": true, "xz": true, "unxz": true, "zstd": true, "unzstd": true, "7z": true,
	"csplit": true, "mktemp": true, "xdg-open": true, "explorer.exe": true, "rsync": true,
}

// windowsWords are CMD and PowerShell names that are not English. They go to
// the shell, fail with 127 and get a local POSIX hint, never a model call.
// "copy", "move", "start" and "type" read as English and are left out.
var windowsWords = map[string]bool{
	"cls": true, "dir": true, "ipconfig": true, "tasklist": true, "taskkill": true, "findstr": true,
	"systeminfo": true, "xcopy": true, "robocopy": true, "setx": true, "md": true, "rd": true,
	"ren": true, "del": true, "erase": true, "gci": true, "gps": true, "sls": true, "iwr": true,
	"irm": true, "tnc": true, "pwsh": true, "powershell": true, "powershell.exe": true,
	"cmd.exe": true, "ver": true,
	"mklink": true, "attrib": true, "icacls": true, "takeown": true, "fc": true,
	"comp": true, "compact": true, "expand": true, "makecab": true, "certutil": true,
	"fsutil": true, "chkdsk": true, "rni": true, "cpi": true, "clc": true, "fhx": true,
	// Known file cmdlets are case-insensitive even with a lowercase noun.
	"get-location": true, "set-location": true, "push-location": true, "pop-location": true,
	"get-childitem": true, "new-item": true, "copy-item": true, "move-item": true,
	"rename-item": true, "remove-item": true, "clear-content": true, "get-content": true,
	"set-content": true, "add-content": true, "out-file": true, "tee-object": true,
	"select-string": true, "compare-object": true, "measure-object": true, "sort-object": true,
	"get-unique": true, "get-acl": true, "set-acl": true, "compress-archive": true,
	"expand-archive": true, "get-filehash": true, "get-psdrive": true, "get-volume": true,
	"resolve-path": true, "split-path": true, "join-path": true, "test-path": true,
	"invoke-item": true, "format-hex": true,
}

// psVerbs are approved PowerShell verbs seen in muscle-memory cmdlets.
var psVerbs = map[string]bool{
	"get": true, "set": true, "new": true, "remove": true, "copy": true, "move": true, "rename": true,
	"select": true, "stop": true, "start": true, "invoke": true, "test": true, "out": true,
	"write": true, "clear": true, "add": true, "import": true, "export": true, "format": true,
	"measure": true, "sort": true, "where": true, "foreach": true, "convertto": true, "convertfrom": true,
}

// notProgram follows "where" in English questions: "where is the config".
var notProgram = map[string]bool{"is": true, "are": true, "am": true, "was": true, "were": true, "do": true, "does": true, "did": true, "can": true, "should": true, "the": true, "my": true}

func isWindowsCommand(word string, args []string) bool {
	lower := strings.ToLower(word)
	if windowsWords[lower] || windowsWords[strings.TrimSuffix(lower, ".exe")] {
		return true
	}
	// where supports switches (/r, /q) and multiple patterns.
	if lower == "where" || lower == "where.exe" {
		return len(args) > 0 && !notProgram[strings.ToLower(args[0])]
	}
	// Verb-Noun cmdlets: Get-ChildItem, Select-String. The capitalized noun
	// keeps hyphenated English ("set-up the db") on the AI route.
	verb, noun, ok := strings.Cut(word, "-")
	if !ok || !psVerbs[strings.ToLower(verb)] || noun == "" || noun[0] < 'A' || noun[0] > 'Z' {
		return false
	}
	for _, r := range noun {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

func isAssignment(f string) bool {
	eq := strings.IndexByte(f, '=')
	if eq <= 0 {
		return false
	}
	for k, r := range f[:eq] {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (k == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func isPathLike(w string) bool {
	return strings.HasPrefix(w, "../") || strings.HasPrefix(w, "./") || strings.HasPrefix(w, "/") || strings.HasPrefix(w, "~/")
}

func hasShellSignal(line string, args []string) bool {
	for _, op := range []string{"|", "&&", ";", "$(", "`"} {
		if strings.Contains(line, op) {
			return true
		}
	}
	for k := 0; k+1 < len(line); k++ {
		if line[k] == '$' {
			if c := line[k+1]; c == '_' || c == '{' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				return true
			}
		}
	}
	for _, a := range args {
		// -x, --foo, -la; not "-5" or a lone "-".
		if len(a) > 1 && a[0] == '-' && (a[1] == '-' || (a[1] >= 'a' && a[1] <= 'z') || (a[1] >= 'A' && a[1] <= 'Z')) {
			return true
		}
	}
	return false
}

func isNaturalFindArg(second string) bool {
	s := strings.ToLower(second)
	switch s {
	case "all", "every", "any", "the", "my", "running", "large", "big", "files", "containers", "processes", "ports":
		return true
	default:
		return false
	}
}

// looksLikeSentence catches English requests that start with "find" but not
// with a known determiner ("find log files older than 30 days ..."). A real
// find invocation almost always carries an expression flag (-name, -type,
// -mtime ...); a sentence has none, and no shell metacharacters either.
func looksLikeSentence(line string, fields []string) bool {
	if len(fields) < 4 || strings.ContainsAny(line, "|;&<>$`(){}*\"'\\") {
		return false
	}
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "-") {
			return false
		}
	}
	return true
}
