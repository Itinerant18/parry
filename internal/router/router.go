package router

import (
	"os/exec"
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

var shellBuiltins = map[string]bool{
	"cd": true, "pwd": true, "export": true, "unset": true, "alias": true,
	"unalias": true, "echo": true, "printf": true, "history": true, "exit": true,
	"clear": true, "true": true, "false": true, "test": true, "[": true,
	"pushd": true, "popd": true, "jobs": true, "fg": true, "bg": true, "umask": true,
	"command": true, "builtin": true, "source": true, ".": true, "read": true, "type": true,
	"wait": true, "eval": true, "exec": true, "set": true, "shift": true, "trap": true, "kill": true,
}

// Classify routes input locally without touching an LLM.
func Classify(raw string) Decision {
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

	// Explicit raw shell force prefix (!)
	if strings.HasPrefix(trimmed, "!") {
		return Decision{Kind: RouteShell, Payload: strings.TrimSpace(trimmed[1:])}
	}

	fields := strings.Fields(trimmed)
	first := fields[0]

	// Handle natural-language "find all ..." vs POSIX "find . -name ..."
	if first == "find" && len(fields) >= 2 && (isNaturalFindArg(fields[1]) || looksLikeSentence(trimmed, fields)) {
		return Decision{Kind: RouteAI, Payload: trimmed}
	}

	// Local script path (./script.sh, /usr/bin/foo)
	if strings.HasPrefix(first, "../") || strings.HasPrefix(first, "./") || strings.HasPrefix(first, "/") || strings.HasPrefix(first, "~/") {
		return Decision{Kind: RouteShell, Payload: trimmed}
	}

	// Shell builtins
	if shellBuiltins[first] {
		return Decision{Kind: RouteShell, Payload: trimmed}
	}

	// Check if first token exists on $PATH
	if _, err := exec.LookPath(first); err == nil {
		return Decision{Kind: RouteShell, Payload: trimmed}
	}

	// Default fallback: treat as plain English for the AI Planner
	return Decision{Kind: RouteAI, Payload: trimmed}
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
