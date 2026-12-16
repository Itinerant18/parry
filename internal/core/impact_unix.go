//go:build unix

package core

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Itinerant18/parry/internal/redact"
	"mvdan.cc/sh/v3/syntax"
)

// Count refers to distinct direct target names. A nil count is unknown,
// including when some candidates are visible. No shell or probe is run.
type Impact struct {
	Status   string   `json:"status"`
	Count    *int     `json:"count"`
	Items    []Effect `json:"items,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Escalate bool     `json:"requires_typed_confirmation,omitempty"`
	Hint     string   `json:"dry_run_hint,omitempty"`
}
type Effect struct {
	Action string `json:"action"`
	Target string `json:"target"`
	State  string `json:"state"`
}

const PreviewLimit = 8
const Unavailable = "unavailable"

func unknownImpact(reason string) Impact {
	return Impact{Status: "unknown", Reason: reason, Escalate: true}
}

// Preview is for inspection only. A real approval always takes its own snapshot.
func Preview(cwd, cmd string) Impact { return snapshotLaunch(cwd, cmd, true, true).report() }

func (s launchSnapshot) report() Impact {
	if !s.valid {
		return Impact{Status: Unavailable, Reason: "Could not verify syntax, paths or glob limits"}
	}
	p := s.impact
	p.Items = slices.Clone(p.Items)
	if p.Count != nil {
		n := *p.Count
		p.Count = &n
	}
	return p
}

func (s launchSnapshot) lookup(name string) (reviewFile, bool) {
	for _, f := range s.files {
		if !f.executable && f.name == name {
			return f, true
		}
	}
	return reviewFile{}, false
}

func fileState(f reviewFile) string {
	switch {
	case f.link == nil:
		return "missing"
	case f.link.Mode()&os.ModeSymlink != 0:
		return "symlink"
	case f.link.IsDir():
		return "directory"
	case f.link.Mode().IsRegular():
		return "file"
	default:
		return "special file"
	}
}

func (p *Impact) uncertain(reason string) {
	p.Status = "unknown"
	p.Escalate = true
	p.Count = nil
	if p.Reason == "" {
		p.Reason = reason
	}
}

// Operands are parsed only for closed flag sets. A model cannot supply
// an option grammar, a target list, or a dry-run implementation.
func (s *launchSnapshot) estimate(st *syntax.Stmt, add func(string, bool)) Impact {
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(call.Assigns) > 0 || st.Background || st.Negated || st.Coprocess {
		return unknownImpact("Compound command or shell state")
	}
	name := staticName(call.Args[0])
	if name == "" || strings.Contains(name, "/") && name != "/bin/"+filepath.Base(name) && name != "/usr/bin/"+filepath.Base(name) {
		return unknownImpact("Executable cannot be identified")
	}
	bin := filepath.Base(name)
	// No command substitutions or process substitutions, even in output data.
	dynamic := false
	syntax.Walk(st, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp, *syntax.ParamExp, *syntax.ExtGlob:
			dynamic = true
		}
		return !dynamic
	})
	if dynamic {
		return unknownImpact("Shell expansion can change the targets")
	}
	p := Impact{Status: "bounded"}
	seen := map[string]string{}
	record := func(action, target, state string) {
		if previous, exists := seen[target]; exists {
			if previous != action {
				p.uncertain("Multiple effects on the same target")
				p.Escalate = true
			}
			return
		}
		seen[target] = action
		if len(p.Items) < PreviewLimit {
			p.Items = append(p.Items, Effect{action, redact.Scrub(target), state})
		} else {
			p.Escalate = true
		}
	}
	file := func(action, target string) {
		add(target, false)
		f, ok := s.lookup(target)
		if !ok {
			p.uncertain("Unresolved target")
			return
		}
		state := fileState(f)
		if state == "special file" || state == "symlink" && action != "remove" && action != "move from" {
			p.uncertain("Special file or symlink may redirect the effect")
			p.Escalate = true
		}
		record(action, target, state)
	}
	args := call.Args[1:]
	switch bin {
	case "echo", "printf", "cat", "pwd", "true", "false":
		if len(st.Redirs) == 0 {
			return unknownImpact("No supported output redirection")
		}
		if bin == "cat" {
			for _, w := range args {
				if staticName(w) == "" {
					return unknownImpact("Unresolved input")
				}
			}
		}
	case "git":
		// Display only a locally derived, fixed hint. Never invoke Git here.
		u := unknownImpact("Git working tree and ignored files were not scanned")
		if len(st.Redirs) == 0 && len(args) == 2 && staticName(args[0]) == "clean" {
			switch staticName(args[1]) {
			case "-f":
				u.Hint = "git clean -n"
			case "-df", "-fd":
				u.Hint = "git clean -nd"
			}
		}
		return u
	case "docker", "kill":
		action := "signal"
		if bin == "docker" {
			if len(args) < 2 {
				return unknownImpact("Missing container selection")
			}
			op := staticName(args[0])
			if !slices.Contains([]string{"stop", "start", "restart", "rm", "kill"}, op) {
				return unknownImpact("Unsupported Docker operation")
			}
			action = "docker " + op
			args = args[1:]
		}
		if len(args) > 128 {
			s.valid = false
			return Impact{}
		}
		if len(args) == 0 {
			return unknownImpact("Missing or excessive resource list")
		}
		for _, arg := range args {
			id := staticName(arg)
			if id == "" || strings.HasPrefix(id, "-") || strings.ContainsAny(id, "<> \t\r\n") {
				return unknownImpact("Resource identifiers or options are unresolved")
			}
			if bin == "kill" {
				n, err := strconv.ParseUint(id, 10, 31)
				if err != nil || n == 0 {
					return unknownImpact("Signal may apply to a process group")
				}
			}
			record(action, id, "unverified identifier")
		}
	case "rm", "rmdir", "unlink", "touch", "mkdir", "chmod", "chown", "cp", "mv":
		words := []string{}
		options, recursive := true, false
		for _, arg := range args {
			word := staticName(arg)
			if options && word == "--" {
				options = false
				continue
			}
			if options && strings.HasPrefix(word, "-") {
				if bin == "rm" && len(word) > 1 && strings.Trim(word[1:], "rfRiIvd") == "" {
					recursive = recursive || strings.ContainsAny(word, "rR")
					continue
				}
				if (bin == "chmod" || bin == "chown" || bin == "cp") && (word == "-R" || word == "-r") {
					recursive = true
					continue
				}
				if (bin == "cp" || bin == "mv") && slices.Contains([]string{"-f", "-i", "-n"}, word) {
					continue
				}
				if bin == "mkdir" && word == "-p" {
					recursive = true
					continue
				}
				return unknownImpact("Option semantics are outside the preview rules")
			}
			if matches, glob := s.patterns[arg.Lit()]; glob {
				if len(matches) == 0 {
					if bin != "rm" && bin != "unlink" && bin != "rmdir" {
						return unknownImpact("Unmatched glob may become a literal operand")
					}
					continue
				}
				for _, m := range matches {
					if options && strings.HasPrefix(m, "-") {
						s.valid = false
						return Impact{}
					}
					words = append(words, m)
					if len(words) > 128 {
						s.valid = false
						return Impact{}
					}
				}
			} else if word != "" {
				words = append(words, word)
			} else {
				return unknownImpact("Dynamic or unsupported operand")
			}
		}
		if len(args) == 0 || len(words) == 0 && len(s.patterns) == 0 {
			return unknownImpact("Missing operands")
		}
		if bin == "chmod" || bin == "chown" {
			if len(words) < 2 {
				return unknownImpact("Missing mode, owner or target")
			}
			words = words[1:]
		}
		if recursive {
			p.uncertain("Nested entries or parent creation are not enumerated")
			p.Escalate = true
		}
		if bin == "cp" || bin == "mv" {
			if len(words) < 2 {
				return unknownImpact("Source or destination unresolved")
			}
			dest := words[len(words)-1]
			dst, ok := s.lookup(dest)
			if !ok {
				return unknownImpact("Destination was not resolved")
			}
			isDir := dst.info != nil && dst.info.IsDir()
			if !isDir && len(words) != 2 {
				return unknownImpact("Multiple sources require a destination directory")
			}
			for _, src := range words[:len(words)-1] {
				f, ok := s.lookup(src)
				if !ok {
					return unknownImpact("Source was not resolved")
				}
				if f.info != nil && f.info.IsDir() {
					p.uncertain("Directory contents are not enumerated")
					p.Escalate = true
				}
				if bin == "mv" {
					file("move from", src)
				}
				to := dest
				if isDir {
					to = strings.TrimSuffix(dest, "/") + "/" + filepath.Base(src)
				}
				file("write destination", to)
			}
		} else {
			action := map[string]string{"rm": "remove", "rmdir": "remove", "unlink": "remove", "touch": "touch", "mkdir": "create directory", "chmod": "change mode", "chown": "change owner"}[bin]
			for _, word := range words {
				file(action, word)
			}
		}
	default:
		return unknownImpact("No local rule for this command")
	}
	for _, r := range st.Redirs {
		switch r.Op.String() {
		case "<":
			continue
		case ">", ">|", "&>", ">>", "&>>":
			name := staticName(r.Word)
			if name == "" {
				return unknownImpact("Unresolved output redirection")
			}
			action := "overwrite or create"
			if strings.HasSuffix(r.Op.String(), ">>") {
				action = "append or create"
			}
			file(action, name)
		default:
			return unknownImpact("Unsupported redirection")
		}
	}
	if p.Status == "bounded" {
		count := len(seen)
		p.Count = &count
		if count == 0 {
			p.Reason = "No matching direct targets"
		}
	}
	return p
}
