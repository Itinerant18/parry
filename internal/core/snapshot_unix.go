//go:build unix

package core

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Files can be replaced while the user reviews a command. Compare identities
// without opening targets for data, executing anything or evaluating expansions.
// This catches stale reviews. A shell can still resolve dynamic names, aliases,
// or another resource after the last check. It is not a filesystem sandbox.
type launchSnapshot struct {
	dir   os.FileInfo
	uid   int
	env   [32]byte
	files []reviewFile
	valid bool
}

type reviewFile struct {
	name               string
	path               string
	info, link, parent os.FileInfo
	executable         bool
}

func executionEnv() [32]byte {
	// In-memory only. NUL cannot occur in a Unix environment entry.
	h := sha256.New()
	for _, entry := range os.Environ() {
		h.Write([]byte(entry))
		h.Write([]byte{0})
	}
	return [32]byte(h.Sum(nil))
}

func resolveReviewFile(cwd, name string, executable bool) (reviewFile, bool) {
	f := reviewFile{name: name, executable: executable}
	if executable && !strings.Contains(name, "/") {
		// PATH can contain relative directories. Resolve against the session cwd,
		// which can differ from the wrapper's working directory after cd.
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			path := dir + "/" + name
			if dir == "" {
				path = name
			}
			if !filepath.IsAbs(path) {
				path = cwd + "/" + path
			}
			info, err := os.Stat(path)
			if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
				f.path, f.info = path, info
				break
			}
		}
		// A missing executable may be a builtin or a typo. A new PATH match
		// before consumption invalidates the review.
		return f, true
	}
	f.path = name
	if !filepath.IsAbs(name) {
		f.path = cwd + "/" + name
	}
	info, err := os.Stat(f.path)
	if err != nil && !os.IsNotExist(err) {
		return f, false
	}
	f.info = info
	if !executable {
		// Check the directory entry as well as the resolved referent. A
		// replacement symlink can still refer to the same underlying file.
		f.link, err = os.Lstat(f.path)
		if err != nil && !os.IsNotExist(err) {
			return f, false
		}
		parent, _ := filepath.Split(f.path)
		f.parent, err = os.Stat(parent)
		if err != nil && !os.IsNotExist(err) {
			return f, false
		}
	}
	return f, true
}

func snapshotLaunch(cwd, cmd string, reviewFiles bool) launchSnapshot {
	dir, err := os.Stat(cwd)
	if err != nil || !dir.IsDir() {
		return launchSnapshot{}
	}
	s := launchSnapshot{dir: dir, uid: os.Geteuid(), env: executionEnv(), valid: true}
	if !reviewFiles {
		return s
	}
	seen := map[string]bool{}
	add := func(name string, executable bool) {
		if name == "" || !s.valid {
			return
		}
		key := name
		if executable {
			key = "\x00" + name
		}
		if seen[key] {
			return
		}
		seen[key] = true
		if len(seen) > 128 {
			s.valid = false
			return
		}
		file, ok := resolveReviewFile(cwd, name, executable)
		s.valid = ok
		s.files = append(s.files, file)
	}
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	add(shell, true)
	// Only statically identifiable names. The exact original command is bound
	// separately, including operators, quoting and any selected target IDs.
	parseErr := syntax.NewParser(syntax.Variant(syntax.LangBash)).Stmts(strings.NewReader(cmd), func(stmt *syntax.Stmt) bool {
		syntax.Walk(stmt, func(n syntax.Node) bool {
			switch x := n.(type) {
			case *syntax.CallExpr:
				if len(x.Args) > 0 {
					name := staticName(x.Args[0])
					add(name, true)
					// Conservative operand inventory. Some option values
					// may be counted as paths. Never expand words or globs.
					switch filepath.Base(name) {
					case "rm", "rmdir", "mkdir", "mv", "cp", "touch", "cat", "unlink", "truncate", "chmod", "chown", "ln":
						options := true
						for _, arg := range x.Args[1:] {
							word := staticName(arg)
							if options && word == "--" {
								options = false
								continue
							}
							if word == "-" || (options && strings.HasPrefix(word, "-")) {
								continue
							}
							add(word, false)
							if !s.valid {
								break
							}
						}
					}
				}
			case *syntax.Redirect:
				switch x.Op {
				case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc, syntax.DplIn, syntax.DplOut:
				default:
					add(staticName(x.Word), false)
				}
			}
			return s.valid
		})
		return s.valid
	})
	s.valid = s.valid && parseErr == nil
	return s
}

func staticName(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	if len(w.Parts) == 1 {
		switch part := w.Parts[0].(type) {
		case *syntax.SglQuoted:
			if !part.Dollar {
				return part.Value
			}
		case *syntax.DblQuoted:
			if !part.Dollar && len(part.Parts) == 1 {
				if lit, ok := part.Parts[0].(*syntax.Lit); ok && !strings.Contains(lit.Value, "\\") {
					return lit.Value
				}
			}
		}
	}
	name := w.Lit()
	if strings.ContainsAny(name, "\\*?[]{}~") {
		return ""
	}
	return name
}

func (s launchSnapshot) matches(cwd string) bool {
	if !s.valid || s.uid != os.Geteuid() || s.env != executionEnv() {
		return false
	}
	dir, err := os.Stat(cwd)
	if err != nil || !os.SameFile(s.dir, dir) {
		return false
	}
	for _, f := range s.files {
		current, ok := resolveReviewFile(cwd, f.name, f.executable)
		if !ok || f.path != current.path || !sameResource(f.info, current.info) ||
			!sameResource(f.link, current.link) || !sameResource(f.parent, current.parent) {
			return false
		}
	}
	return true
}

func sameResource(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	return a.IsDir() || (a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()))
}
