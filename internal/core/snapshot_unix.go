//go:build unix

package core

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"mvdan.cc/sh/v3/syntax"
)

func accountID() string            { return strconv.Itoa(os.Geteuid()) }
func pinIdentity(os.FileInfo) bool { return true }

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
				f.link, err = os.Lstat(path)
				if err != nil {
					return f, false
				}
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
	return f, true
}

func (s *launchSnapshot) review(cwd, cmd string, estimate bool, add func(string, bool)) {
	// Only statically identifiable names and bounded glob sets. The exact original command is bound
	// separately, including operators, quoting and any selected target IDs.
	var first *syntax.Stmt
	statements := 0
	parseErr := syntax.NewParser(syntax.Variant(syntax.LangBash)).Stmts(strings.NewReader(cmd), func(stmt *syntax.Stmt) bool {
		statements++
		if statements == 1 {
			first = stmt
		}
		syntax.Walk(stmt, func(n syntax.Node) bool {
			switch x := n.(type) {
			case *syntax.Word:
				// Only unquoted metacharacters cause pathname expansion.
				for _, part := range x.Parts {
					lit, ok := part.(*syntax.Lit)
					if !ok || lit.Value == "[" || !strings.ContainsAny(lit.Value, "*?[") {
						continue
					}
					pattern := x.Lit()
					if pattern == "" {
						s.valid = false
						break
					}
					if _, exists := s.patterns[pattern]; exists {
						break
					}
					if len(s.patterns) >= 16 {
						s.valid = false
						break
					}
					names, ok := globNames(cwd, pattern)
					if !ok {
						s.valid = false
						break
					}
					if s.patterns == nil {
						s.patterns = make(map[string][]string)
					}
					s.patterns[pattern] = names
					for _, name := range names {
						add(name, false)
					}
					break
				}
			case *syntax.CallExpr:
				if len(x.Args) > 0 {
					name := staticName(x.Args[0])
					add(name, true)
					// Conservative operand inventory. Some option values
					// may be counted as paths. Never evaluate shell code.
					switch filepath.Base(name) {
					case "rm", "rmdir", "mkdir", "mv", "cp", "touch", "cat", "unlink", "truncate", "chmod", "chown", "ln", "ls":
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
	if estimate && s.valid {
		if statements == 1 {
			s.impact = s.estimate(first, add)
		} else {
			s.impact = unknownImpact("Multiple statements or no simple command")
		}
	}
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

// Compare bounded directory membership including the zero-match case.
// Never recurse through directories or ask a shell to expand user input.
func globNames(cwd, pattern string) ([]string, bool) {
	dir, base := filepath.Split(pattern)
	if strings.ContainsAny(dir, "*?[") || strings.ContainsAny(pattern, "\\{}~") ||
		strings.Contains(pattern, "**") || strings.Contains(base, "[") {
		return nil, false
	}
	path := dir
	if !filepath.IsAbs(dir) {
		path = cwd + "/" + dir
	}
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer func() { _ = d.Close() }()
	var names []string
	for total := 0; ; {
		batch, err := d.ReadDir(128)
		total += len(batch)
		if total > 8192 || (err != nil && err != io.EOF) {
			return nil, false
		}
		for _, entry := range batch {
			name := entry.Name()
			if strings.HasPrefix(name, ".") && !strings.HasPrefix(base, ".") {
				continue
			}
			match, e := filepath.Match(base, name)
			if e != nil {
				return nil, false
			}
			if match {
				if len(names) >= 128 {
					return nil, false
				}
				names = append(names, dir+name)
			}
		}
		if err == io.EOF {
			break
		}
	}
	slices.Sort(names)
	return names, true
}
