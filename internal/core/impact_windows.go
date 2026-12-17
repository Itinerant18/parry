package core

import (
	"path/filepath"
	"strings"

	"github.com/Itinerant18/parry/internal/redact"
)

// Limit previews to a closed set of switches and filesystem operands.
// Include sources and derived destinations in the approval snapshot.
func (s *launchSnapshot) windowsTargets(args []string, add func(string, bool)) Impact {
	bin := strings.ToLower(args[0])
	action := ""
	switch bin {
	case "git":
		p := unknownImpact("Git working tree and ignored files were not scanned")
		if len(args) == 3 && args[1] == "clean" && args[2] == "-fd" {
			p.Hint = "git clean -nd"
		}
		return p
	case "rm", "del", "erase", "rd", "rmdir", "remove-item", "ri":
		action = "remove"
	case "md", "mkdir", "new-item", "ni", "touch":
		action = "create"
	case "copy", "cp", "copy-item", "cpi":
		action = "copy to"
	case "move", "mv", "move-item", "mi":
		action = "move to"
	case "ren", "rename-item", "rni":
		action = "rename to"
	case "set-content", "add-content", "clear-content", "sc", "ac", "clc", "out-file":
		action = "write"
	case "get-childitem", "get-content", "dir", "ls", "cat", "type", "cd", "pushd", "set-location", "push-location", "get-filehash", "get-item", "test-path":
		action = "inspect"
	default:
		return unknownImpact("No static Windows target preview")
	}
	var paths []string
	var destination string
	recursive := false
	for i := 1; i < len(args); i++ {
		word := args[i]
		switch strings.ToLower(word) {
		case "-destination", "-newname":
			i++
			if i >= len(args) || destination != "" || !strings.HasSuffix(action, " to") || !windowsFileOperand(args[i]) {
				return unknownImpact("Ambiguous destination")
			}
			destination = args[i]
			continue
		case "-path", "-literalpath", "-filepath", "-force", "-f", "-append", "/f", "/q", "/y":
			continue
		case "-recurse", "-r", "-rf", "-fr", "/s":
			recursive = true
			continue
		case "-itemtype", "-value":
			i++
			if i >= len(args) {
				return unknownImpact("Missing parameter value")
			}
			continue
		}
		// The second positional argument of Set/Add-Content is data.
		if len(paths) == 1 && (bin == "set-content" || bin == "add-content" || bin == "ac") && !strings.HasPrefix(word, "-") {
			continue
		}
		if !windowsFileOperand(word) {
			return unknownImpact("Unsupported switch, wildcard or provider path")
		}
		paths = append(paths, word)
		add(word, false)
	}
	if destination != "" {
		paths = append(paths, destination)
		add(destination, false)
	}
	if len(paths) == 0 || action == "inspect" {
		return unknownImpact("No direct write target identified")
	}
	p := Impact{Status: "bounded"}
	seen := map[string]bool{}
	record := func(op, path string) {
		if seen[path] {
			return
		}
		seen[path] = true
		f, ok := s.lookup(path)
		if !ok {
			p.uncertain("Unresolved target")
			return
		}
		state := fileState(f)
		if state == "symlink" || state == "special file" || state == "directory" && op != "create" {
			p.uncertain("Linked or nested targets were not scanned")
		}
		if len(p.Items) < PreviewLimit {
			p.Items = append(p.Items, Effect{op, redact.Scrub(path), state})
		} else {
			p.Escalate = true
		}
	}
	if strings.HasSuffix(action, " to") {
		if len(paths) != 2 {
			return unknownImpact("Ambiguous source or destination")
		}
		src, dst := paths[0], paths[1]
		if action != "copy to" {
			record("move from", src)
		}
		if action == "rename to" {
			if filepath.Base(dst) != dst {
				return unknownImpact("Expected a new name")
			}
			dst = filepath.Join(filepath.Dir(src), dst)
		} else if f, ok := s.lookup(dst); ok && f.info != nil && f.info.IsDir() {
			dst = filepath.Join(dst, filepath.Base(src))
		}
		add(dst, false)
		record(action, dst)
	} else {
		for _, path := range paths {
			record(action, path)
		}
	}
	if recursive {
		p.uncertain("Recursive contents were not scanned")
	}
	if p.Status == "bounded" {
		n := len(seen)
		p.Count = &n
	}
	return p
}

func windowsFileOperand(word string) bool {
	return word != "" && !strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "/") &&
		!strings.ContainsAny(word, "*?[]~") && !strings.Contains(word[len(filepath.VolumeName(word)):], ":")
}
