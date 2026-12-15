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
}

var commonEnglishStarters = map[string]bool{
	"find": false, // handled carefully: "find all containers..." vs "find . -name ..."
	"show": true, "list": true, "stop": true, "kill": false, "delete": true,
	"remove": true, "check": true, "how": true, "what": true, "why": true,
	"where": true, "which": false, "count": true, "search": true, "create": true,
	"make": false, "run": true, "start": true, "restart": true, "clean": true,
	"compress": true, "unzip": false, "explain": true, "fix": true, "convert": true,
}

// Classify routes input locally without touching an LLM.
func Classify(raw string) Decision {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Decision{Kind: RouteShell, Payload: ""}
	}

	// Explicit wrapper meta-commands (:ro, :rw, :audit, :help, :quit)
	if strings.HasPrefix(trimmed, ":") {
		return Decision{Kind: RouteBuiltin, Payload: trimmed}
	}

	// Explicit AI force prefix (? or #)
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
	if first == "find" && len(fields) >= 2 && isNaturalFindArg(fields[1]) {
		return Decision{Kind: RouteAI, Payload: trimmed}
	}

	// Local script path (./script.sh, /usr/bin/foo)
	if strings.HasPrefix(first, "./") || strings.HasPrefix(first, "/") || strings.HasPrefix(first, "~/") {
		return Decision{Kind: RouteShell, Payload: trimmed}
	}

	// Shell builtins
	if shellBuiltins[first] {
		return Decision{Kind: RouteShell, Payload: trimmed}
	}

	// Explicit English prose starters that are not on $PATH
	if commonEnglishStarters[strings.ToLower(first)] {
		return Decision{Kind: RouteAI, Payload: trimmed}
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
