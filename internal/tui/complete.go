package tui

import (
	"os"
	"path/filepath"
	"strings"
)

// maxCandidates bounds what one Tab collects and shows.
const maxCandidates = 200

// shellSpecial characters are backslash-escaped in completed words.
const shellSpecial = " \t'\"\\$`&|;<>()*?[]!#{}"

// Complete completes the word before cur: a command name (from commands)
// in command position, otherwise a path relative to cwd. Directories get a
// trailing "/", unique files a trailing space; names are escaped (or kept
// inside the quote the word opened). It returns the new line, the new cursor
// and every candidate when the completion is ambiguous. Nothing runs and no
// process starts: just ReadDir on one directory.
func Complete(line string, cur int, cwd string, commands func(prefix string) []string) (string, int, []string) {
	rs := []rune(line)
	cur = min(max(cur, 0), len(rs))
	// The word starts after the last space that is outside quotes and not
	// backslash-escaped.
	start, quoted := 0, rune(0)
	for i := 0; i < cur; i++ {
		switch r := rs[i]; {
		case quoted != 0:
			if r == quoted {
				quoted = 0
			}
		case r == '\\':
			i++
		case r == '\'' || r == '"':
			quoted = r
		case r == ' ':
			start = i + 1
		}
	}
	word := string(rs[start:cur])
	quote := ""
	if strings.HasPrefix(word, "'") || strings.HasPrefix(word, "\"") {
		quote, word = word[:1], word[1:]
	} else {
		word = strings.ReplaceAll(word, "\\", "")
	}

	var names []string // full replacement text for word (unescaped)
	var shown []string // what to list for an ambiguous match
	if commandPosition(string(rs[:start])) && !strings.Contains(word, "/") {
		if word == "" || commands == nil {
			return line, cur, nil
		}
		for _, n := range commands(word) {
			if n == Sanitize(n) {
				names = append(names, n)
			}
		}
		if len(names) > maxCandidates {
			names = names[:maxCandidates]
		}
		shown = names
	} else {
		dirPart, base := "", word
		if i := strings.LastIndex(word, "/"); i >= 0 {
			dirPart, base = word[:i+1], word[i+1:]
		}
		dir := dirPart
		if dir == "" {
			dir = "."
		}
		if dir == "~/" || strings.HasPrefix(dir, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				dir = filepath.Join(home, dir[2:])
			}
		}
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(cwd, dir)
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			n := e.Name()
			// A name with a newline or escape would split or hide the
			// command once inserted; it is never offered.
			if n != Sanitize(n) || !strings.HasPrefix(n, base) || (strings.HasPrefix(n, ".") && !strings.HasPrefix(base, ".")) {
				continue
			}
			isDir := e.IsDir()
			if e.Type()&os.ModeSymlink != 0 {
				if fi, err := os.Stat(filepath.Join(dir, n)); err == nil {
					isDir = fi.IsDir()
				}
			}
			if isDir {
				n += "/"
			}
			names = append(names, dirPart+n)
			shown = append(shown, n)
			if len(names) == maxCandidates {
				break
			}
		}
	}
	if len(names) == 0 {
		return line, cur, nil
	}
	done := len(names) == 1
	text := names[0]
	if !done {
		text = commonPrefix(names)
	}
	var out string
	if quote != "" {
		out = quote + text
		if done && !strings.HasSuffix(text, "/") {
			out += quote
		}
	} else {
		out = escape(text)
	}
	if done && !strings.HasSuffix(text, "/") {
		out += " "
	}
	rest := rs[cur:]
	newLine := string(rs[:start]) + out + string(rest)
	if done {
		shown = nil
	}
	return newLine, start + len([]rune(out)), shown
}

// commandPosition reports whether the next word is a command name: at the
// start of the line or after a list or pipe operator.
func commandPosition(before string) bool {
	b := strings.TrimSpace(before)
	return b == "" || strings.HasSuffix(b, "|") || strings.HasSuffix(b, "&") ||
		strings.HasSuffix(b, ";") || strings.HasSuffix(b, "(") || b == "sudo" || strings.HasSuffix(b, " sudo")
}

func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(shellSpecial, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func commonPrefix(ss []string) string {
	p := []rune(ss[0])
	for _, s := range ss[1:] {
		r := []rune(s)
		n := 0
		for n < len(p) && n < len(r) && p[n] == r[n] {
			n++
		}
		p = p[:n]
	}
	return string(p)
}
