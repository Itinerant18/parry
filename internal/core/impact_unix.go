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
func (s *launchSnapshot) estimate(root *syntax.Stmt, add func(string, bool)) Impact {
	st, call, ok := previewCall(root)
	if !ok {
		return unknownImpact("Compound command or shell state")
	}
	name := staticName(call.Args[0])
	if name == "" || strings.Contains(name, "/") && name != "/bin/"+filepath.Base(name) && name != "/usr/bin/"+filepath.Base(name) {
		return unknownImpact("Executable cannot be identified")
	}
	bin := filepath.Base(name)
	// No command substitutions or process substitutions, even in output data.
	dynamic := false
	syntax.Walk(root, func(n syntax.Node) bool {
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
	case "tar", "sed":
		words, ok := s.fileWords(bin, args)
		if !ok {
			return unknownImpact("Unresolved file operands")
		}
		switch bin {
		case "tar":
			archive, dir, create, known := tarTargets(words)
			if !known {
				return unknownImpact("Archive options or location unresolved")
			}
			if create {
				if archive != "-" {
					file("create archive", archive)
				}
				break
			}
			if archive != "-" {
				add(archive, false)
			}
			if dir == "" {
				dir = "."
			}
			file("extract into", dir)
			p.uncertain("Archive contents are not enumerated")
		case "sed":
			o, ok := sedTargets(words)
			if !ok {
				return unknownImpact("Unresolved in-place edit or script effects")
			}
			for _, path := range o.paths {
				file("edit in place", path)
				if o.backup != "" {
					file("write backup", path+o.backup)
				}
			}
		}
	case "rm", "rmdir", "unlink", "touch", "mkdir", "chmod", "chown", "cp", "mv",
		"ln", "chgrp", "truncate", "shred", "tee", "install", "rsync", "unzip", "gzip", "gunzip":
		words, ok := s.fileWords(bin, args)
		if !ok {
			return unknownImpact("Unresolved file operands")
		}

		o, ok := parseFileOptions(bin, words)
		if !ok {
			return unknownImpact("Missing file operands or unsupported options")
		}
		if len(o.paths) == 0 && (bin != "rm" && bin != "rmdir" && bin != "unlink" || len(s.patterns) == 0) {
			return unknownImpact("Missing file operands")
		}
		if o.recursive {
			p.uncertain("Nested entries or parent creation are not enumerated")
		}
		switch bin {
		case "ln", "install", "cp", "mv":
			if o.mkdir {
				for _, path := range o.paths {
					file("create directory", path)
				}
				break
			}
			if bin == "ln" && len(o.paths) == 1 {
				o.paths = append(o.paths, ".")
			}
			for _, path := range o.paths {
				add(path, false)
			}
			if !s.destinations(bin, o.paths, &p, file) {
				return unknownImpact("Source or destination unresolved")
			}
		case "rm", "rmdir", "unlink", "touch", "mkdir", "chmod", "chown", "chgrp", "truncate", "shred", "tee":
			action := map[string]string{
				"rm": "remove", "rmdir": "remove", "unlink": "remove", "touch": "touch",
				"mkdir": "create directory", "chmod": "change mode", "chown": "change owner",
				"chgrp": "change group", "truncate": "truncate", "shred": "shred", "tee": "overwrite or create",
			}[bin]
			if bin == "chgrp" || bin == "chmod" || bin == "chown" {
				if len(o.paths) < 2 {
					return unknownImpact("Missing mode, owner, group or target")
				}
				o.paths = o.paths[1:]
			}
			if o.appendMode {
				action = "append or create"
			}
			for _, path := range o.paths {
				file(action, path)
			}
		case "rsync":
			if len(o.paths) < 2 {
				return unknownImpact("Missing transfer destination")
			}
			dest := o.paths[len(o.paths)-1]
			for _, src := range o.paths[:len(o.paths)-1] {
				if !strings.Contains(src, ":") {
					add(src, false)
				}
			}
			if strings.Contains(dest, ":") {
				record("sync to", dest, "remote destination")
			} else {
				file("sync to", dest)
			}
			p.uncertain("Transfer contents and possible deletions are not enumerated")
		case "unzip":
			add(o.paths[0], false)
			if o.dest == "" {
				o.dest = "."
			}
			file("extract into", o.dest)
			p.uncertain("Archive contents are not enumerated")
		case "gzip", "gunzip":
			for _, path := range o.paths {
				if path == "-" {
					continue
				}
				add(path, false)
				if o.stdout {
					continue
				}
				dest := path + ".gz"
				if o.decompress {
					switch {
					case strings.HasSuffix(path, ".gz"):
						dest = strings.TrimSuffix(path, ".gz")
					case strings.HasSuffix(path, ".tgz"):
						dest = strings.TrimSuffix(path, ".tgz") + ".tar"
					default:
						return unknownImpact("Compressed file suffix unresolved")
					}
				}
				if dest == "" {
					return unknownImpact("Missing decompression destination")
				}
				file("write destination", dest)
				if !o.keep {
					file("remove", path)
				}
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

// Accept a simple stream into tee without hiding a second writer on the
// left. The caller still checks the entire pipeline for shell expansion.
func previewCall(st *syntax.Stmt) (*syntax.Stmt, *syntax.CallExpr, bool) {
	if pipe, ok := st.Cmd.(*syntax.BinaryCmd); ok && pipe.Op == syntax.Pipe {
		src, sok := pipe.X.Cmd.(*syntax.CallExpr)
		dst, dok := pipe.Y.Cmd.(*syntax.CallExpr)
		if !sok || !dok || len(src.Args) == 0 || len(dst.Args) == 0 || len(src.Assigns) != 0 ||
			len(pipe.X.Redirs) != 0 || len(st.Redirs) != 0 || st.Background || st.Negated || st.Coprocess ||
			!slices.Contains([]string{"echo", "printf", "cat", "pwd"}, staticName(src.Args[0])) || staticName(dst.Args[0]) != "tee" {
			return nil, nil, false
		}
		st = pipe.Y
	}
	call, ok := st.Cmd.(*syntax.CallExpr)
	return st, call, ok && len(call.Args) > 0 && len(call.Assigns) == 0 && !st.Background && !st.Negated && !st.Coprocess
}

// Reuse the snapshot's bounded glob expansion. Refuse option injection
// through a filename and any word whose value depends on a shell.
func (s *launchSnapshot) fileWords(bin string, args []*syntax.Word) ([]string, bool) {
	var words []string
	options := true
	for _, arg := range args {
		if matches, glob := s.patterns[arg.Lit()]; glob {
			if len(matches) == 0 && bin != "rm" && bin != "unlink" && bin != "rmdir" {
				return nil, false
			}
			for _, name := range matches {
				if options && strings.HasPrefix(name, "-") {
					s.valid = false
					return nil, false
				}
				words = append(words, name)
			}
		} else {
			word := staticName(arg)
			if word == "" {
				// BSD sed -i '' has an explicit empty backup suffix.
				if bin != "sed" || len(arg.Parts) != 1 {
					return nil, false
				}
				switch q := arg.Parts[0].(type) {
				case *syntax.SglQuoted:
					if q.Dollar || q.Value != "" {
						return nil, false
					}
				case *syntax.DblQuoted:
					if q.Dollar || len(q.Parts) != 0 {
						return nil, false
					}
				default:
					return nil, false
				}
			}
			if word == "--" {
				options = false
			}
			words = append(words, word)
		}
		if len(words) > 128 {
			s.valid = false
			return nil, false
		}
	}
	return words, true
}

// Only direct, static options with known arity belong here. Archive
// contents, recursive operations and remote resources never get counts.
type fileOptions struct {
	paths                                                  []string
	recursive, mkdir, appendMode, keep, decompress, stdout bool
	dest, backup                                           string
}

func parseFileOptions(bin string, words []string) (fileOptions, bool) {
	o := fileOptions{decompress: bin == "gunzip"}
	options := true
	for i := 0; i < len(words); i++ {
		arg := words[i]
		if arg == "" {
			return o, false
		}
		if options && arg == "--" {
			options = false
			continue
		}
		if !options || !strings.HasPrefix(arg, "-") || arg == "-" {
			o.paths = append(o.paths, arg)
			continue
		}
		short := arg[1:]
		switch bin {
		case "rm":
			if strings.Trim(short, "rfRiIvd") != "" {
				return o, false
			}
			o.recursive = o.recursive || strings.ContainsAny(short, "rR")
		case "cp", "mv":
			if bin == "cp" && (arg == "-r" || arg == "-R") {
				o.recursive = true
				continue
			}
			if arg != "-f" && arg != "-i" && arg != "-n" {
				return o, false
			}
		case "mkdir":
			if arg != "-p" {
				return o, false
			}
			o.recursive = true
		case "ln":
			if strings.Trim(short, "sfivPL") != "" && arg != "--symbolic" && arg != "--force" {
				return o, false
			}
		case "chgrp", "chmod", "chown":
			if arg != "-R" && arg != "-r" && arg != "--recursive" {
				return o, false
			}
			o.recursive = true
		case "truncate", "shred", "install":
			key, _, attached := strings.Cut(arg, "=")
			var simple, value, long string
			switch bin {
			case "truncate":
				simple, value, long = "co", "sr", "--size --reference"
			case "shred":
				simple, value, long = "fuvxz", "ns", "--iterations --size --random-source"
				if arg == "--remove" || arg == "--zero" {
					continue
				}
			case "install":
				simple, value, long = "cdDpv", "mog", "--mode --owner --group"
				if strings.Trim(short, simple) == "" {
					o.mkdir = o.mkdir || strings.Contains(short, "d")
					o.recursive = o.recursive || strings.ContainsAny(short, "dD")
				}
			}
			if strings.Trim(short, simple) == "" {
				continue
			}
			if strings.Contains(value, short[:1]) {
				attached = len(short) > 1
			} else if !slices.Contains(strings.Fields(long), key) {
				return o, false
			}
			if !attached {
				i++
				if i >= len(words) || words[i] == "" {
					return o, false
				}
			}
		case "tee":
			if strings.Trim(short, "ai") != "" && arg != "--append" && arg != "--ignore-interrupts" {
				return o, false
			}
			o.appendMode = o.appendMode || arg == "--append" || (!strings.HasPrefix(short, "-") && strings.Contains(short, "a"))
		case "gzip", "gunzip":
			switch arg {
			case "--keep":
				o.keep = true
			case "--decompress", "--uncompress":
				o.decompress = true
			case "--stdout", "--to-stdout", "--test", "--list":
				o.stdout = true
			case "--force", "--quiet", "--verbose":
			default:
				if strings.Trim(short, "123456789cdfklnqtv") != "" {
					return o, false
				}
				o.keep = o.keep || strings.Contains(short, "k")
				o.stdout = o.stdout || strings.ContainsAny(short, "clt")
				o.decompress = o.decompress || strings.Contains(short, "d")
			}
		case "rsync":
			if strings.Trim(short, "avrzplogtDHAXhuWqP") != "" && !slices.Contains([]string{
				"--archive", "--recursive", "--verbose", "--progress", "--compress", "--delete", "--del",
				"--delete-before", "--delete-after", "--delete-during", "--delete-delay", "--delete-excluded", "--delete-missing-args",
			}, arg) {
				return o, false
			}
		case "unzip":
			switch {
			case arg == "-d":
				i++
				if i >= len(words) || words[i] == "" || o.dest != "" {
					return o, false
				}
				o.dest = words[i]
			case strings.HasPrefix(arg, "-d") && o.dest == "":
				o.dest = arg[2:]
			case strings.Trim(short, "oqnj") != "":
				return o, false
			}
		default:
			return o, false
		}
	}
	return o, true
}

// Parse common tar bundles (-czf, xf), long options and a single -C.
// Do not inspect members, run a compressor, or guess the default archive.
func tarTargets(words []string) (archive, dir string, create, ok bool) {
	var extract bool
	for i := 0; i < len(words); i++ {
		arg := words[i]
		if arg == "" {
			return
		}
		if arg == "--" {
			break
		}
		key, val, attached := strings.Cut(arg, "=")
		switch {
		case arg == "--create":
			create = true
			continue
		case arg == "--extract" || arg == "--get":
			extract = true
			continue
		case arg == "--gzip" || arg == "--verbose" || arg == "--bzip2" || arg == "--xz":
			continue
		case key == "--file" || key == "--directory":
		case i > 0 && !strings.HasPrefix(arg, "-"):
			continue
		default:
			flags := strings.TrimPrefix(arg, "-")
			if flags == "" {
				return
			}
			attached = false
			key = ""
			for j := 0; j < len(flags); j++ {
				switch flags[j] {
				case 'c':
					create = true
				case 'x':
					extract = true
				case 'z', 'v', 'J', 'j', 'a', 'p':
				case 'C', 'f':
					key = "--file"
					if flags[j] == 'C' {
						key = "--directory"
					}
					val = flags[j+1:]
					attached = val != ""
					if attached && arg[0] != '-' {
						return
					}
					j = len(flags)
				default:
					return
				}
			}
			if key == "" {
				continue
			}
		}
		if !attached {
			i++
			if i >= len(words) {
				return
			}
			val = words[i]
		}
		if val == "" {
			return
		}
		if key == "--file" && archive == "" {
			archive = val
		} else if key == "--directory" && dir == "" {
			dir = val
		} else {
			return
		}
	}
	ok = create != extract && archive != "" && !strings.Contains(archive, ":")
	return
}

// A bounded edit must have a known input list and a substitution with
// no secondary writes or shell commands. Never execute a sed program.
func sedTargets(words []string) (fileOptions, bool) {
	var o fileOptions
	inPlace, script, explicit := false, false, false
	for i := 0; i < len(words); i++ {
		arg := words[i]
		switch {
		case strings.HasPrefix(arg, "-i") || arg == "--in-place" || strings.HasPrefix(arg, "--in-place="):
			if inPlace {
				return o, false
			}
			inPlace = true
			if strings.HasPrefix(arg, "--") {
				_, o.backup, _ = strings.Cut(arg, "=")
			} else {
				o.backup = arg[2:]
			}
			if strings.ContainsAny(o.backup, "*/") {
				return o, false
			}
			if arg == "-i" && i+1 < len(words) && words[i+1] == "" {
				i++
			}
			continue
		case arg == "-E" || arg == "-r" || arg == "-n":
			continue
		case arg == "-e" || arg == "--expression":
			if script && !explicit {
				return o, false // a later -e changes the first script into an operand
			}
			explicit = true
			i++
			if i == len(words) {
				return o, false
			}
			arg = words[i]
		case arg == "--" && script:
			o.paths = append(o.paths, words[i+1:]...)
			return o, inPlace && len(o.paths) > 0 && !slices.Contains(o.paths, "")
		case strings.HasPrefix(arg, "-") || arg == "":
			return o, false
		case script:
			o.paths = append(o.paths, arg)
			continue
		}
		if len(arg) < 4 || arg[0] != 's' || !strings.ContainsRune("/|#:@,", rune(arg[1])) || strings.ContainsAny(arg, ";\r\n") {
			return o, false
		}
		parts := strings.Split(arg[2:], arg[1:2])
		if len(parts) != 3 || strings.Trim(parts[2], "igpI0123456789") != "" {
			return o, false
		}
		script = true
	}
	return o, inPlace && script && len(o.paths) > 0
}

func (s *launchSnapshot) destinations(bin string, words []string, p *Impact, file func(string, string)) bool {
	if len(words) < 2 {
		return false
	}
	dest := words[len(words)-1]
	dst, ok := s.lookup(dest)
	if !ok {
		return false
	}
	isDir := dst.info != nil && dst.info.IsDir()
	if !isDir && len(words) != 2 {
		return false
	}
	for _, src := range words[:len(words)-1] {
		f, ok := s.lookup(src)
		if !ok {
			return false
		}
		if bin != "ln" && f.info != nil && f.info.IsDir() {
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
		if bin == "ln" {
			file("create link", to)
		} else {
			file("write destination", to)
		}
	}
	return true
}
