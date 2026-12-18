package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Itinerant18/parry/internal/router"
	"github.com/Itinerant18/parry/internal/tui"
)

// promptParts returns the prompt text before and after the live route tag:
// "RW ~/w/s/parry (main) " + "sh" + " ❯ ".
func (s *session) promptParts() (string, string) {
	mode := "RW"
	if s.readOnly {
		mode = "RO"
	}
	if s.autoRead {
		mode += "·AUTO"
	}
	if s.planOnly {
		mode = "PLAN"
	}
	home, _ := os.UserHomeDir()
	head := tui.Pill(mode) + " " + highlightPath(shortPath(s.cwd, home))
	branch := ""
	if s.gitPending != nil {
		// Never hold the first prompt for the startup lookup (~7 ms on
		// WSL's 9p /mnt/c); show the branch from the next prompt instead.
		select {
		case r := <-s.gitPending:
			s.gitPending = nil
			if s.gitCWD == s.cwd {
				s.gitHead, branch = r.head, r.branch
			} else { // the user cd'ed first: look up the new directory
				s.gitCWD, s.gitHead = s.cwd, gitHeadPath(s.cwd)
				branch = readBranch(s.gitHead)
			}
		default:
		}
	} else {
		if s.gitCWD != s.cwd {
			s.gitCWD, s.gitHead = s.cwd, gitHeadPath(s.cwd)
		}
		branch = readBranch(s.gitHead)
	}
	if b := branch; b != "" {
		head += " " + tui.Dim("("+tui.Sanitize(b)+")")
	}
	head += " "
	if n := len(s.history); n > 0 && s.history[n-1].ExitCode != 0 {
		head += tui.Alert(fmt.Sprintf("(exit %d)", s.history[n-1].ExitCode)) + " "
	}
	return head, " " + tui.Accent("❯") + " "
}

// prompt is the full static prompt for line mode (no live tag).
func (s *session) prompt() string {
	head, end := s.promptParts()
	return head + strings.TrimLeft(end, " ")
}

func (s *session) lineOptions() tui.LineOptions {
	head, end := s.promptParts()
	return tui.LineOptions{
		Prompt: head,
		End:    end,
		Tag: func(line string) string {
			d := router.Preview(line)
			return tui.RouteTag(string(d.Kind), strings.TrimSpace(line) == "")
		},
		History: s.recallHistory,
		Refresh: router.Ready(),
		Complete: func(line string, cur int) (string, int, []string) {
			return tui.Complete(line, cur, s.cwd, router.Executables)
		},
	}
}

// recallHistory is approved commands from the audit log, then lines typed
// this session (including English prompts), oldest first, newest unique.
func (s *session) recallHistory() []string {
	all := append(s.auditLogger.RecentCommands(1000), s.typed...)
	seen := map[string]bool{}
	var out []string
	for i := len(all) - 1; i >= 0; i-- {
		if h := all[i]; h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// shortPath abbreviates home to ~ and every directory but the last to its
// first letter once the path has more than three parts: ~/w/s/parry.
func shortPath(p, home string) string {
	if filepath.Separator == '\\' && strings.Contains(p, "\\") {
		if home != "" && (strings.EqualFold(p, home) || strings.HasPrefix(strings.ToLower(p), strings.ToLower(home)+"\\")) {
			return shortWindows("~" + p[len(home):])
		}
		return shortWindows(p)
	}
	if home != "" && (p == home || strings.HasPrefix(p, home+"/")) {
		p = "~" + p[len(home):]
	}
	parts := strings.Split(p, "/")
	if len(parts) <= 3 {
		return p
	}
	for i := 0; i < len(parts)-1; i++ {
		if r := []rune(parts[i]); len(r) > 1 && parts[i] != "~" {
			n := 1
			if r[0] == '.' && len(r) > 1 {
				n = 2 // keep ".c" for .config
			}
			parts[i] = string(r[:n])
		}
	}
	return strings.Join(parts, "/")
}

type gitLookup struct{ head, branch string }

// startGitLookup finds .git off the startup path. On WSL's 9p /mnt/c each
// stat costs ~1 ms and, run during startup, contends with config loading;
// started here it overlaps Bubble Tea's terminal setup instead.
func (s *session) startGitLookup() {
	ch, cwd := make(chan gitLookup, 1), s.cwd
	s.gitCWD, s.gitPending = cwd, ch
	go func() {
		p := gitHeadPath(cwd)
		ch <- gitLookup{p, readBranch(p)}
	}()
}

// gitBranch reads the branch from .git/HEAD in dir or a parent, without a
// subprocess. Worktrees and submodules point .git at the real git dir with
// a "gitdir:" file. Detached HEADs show a short hash.
func gitBranch(dir string) string { return readBranch(gitHeadPath(dir)) }

// readBranch is the per-prompt part: one small read, so a checkout shows at
// the next prompt. ~1 ms on WSL's 9p /mnt/c, tens of µs on a native disk.
func readBranch(headPath string) string {
	if headPath == "" {
		return ""
	}
	head, err := os.ReadFile(headPath)
	if err != nil || len(head) > 512 {
		return ""
	}
	h := strings.TrimSpace(string(head))
	if ref, ok := strings.CutPrefix(h, "ref: "); ok {
		return strings.TrimPrefix(ref, "refs/heads/")
	}
	if len(h) >= 7 {
		return h[:7]
	}
	return ""
}

// gitHeadPath finds HEAD for dir by walking up; the session caches it per
// cwd because each stat is a round trip on 9p.
func gitHeadPath(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		dotgit := filepath.Join(d, ".git")
		if fi, err := os.Stat(dotgit); err == nil {
			gitdir := dotgit
			if !fi.IsDir() {
				b, err := os.ReadFile(dotgit)
				if err != nil || !strings.HasPrefix(string(b), "gitdir:") {
					return ""
				}
				gitdir = strings.TrimSpace(strings.TrimPrefix(string(b), "gitdir:"))
				if !filepath.IsAbs(gitdir) {
					gitdir = filepath.Join(d, gitdir)
				}
			}
			return filepath.Join(gitdir, "HEAD")
		}
		if parent := filepath.Dir(d); parent == d {
			return ""
		}
	}
}

// shortWindows keeps the root and the last two folders once a path is deep:
// C:\workspace\smart_ai_terminal\parry\cmd -> C:\...\parry\cmd.
func shortWindows(p string) string {
	parts := strings.Split(p, "\\")
	if len(parts) <= 4 {
		return p
	}
	return parts[0] + "\\...\\" + strings.Join(parts[len(parts)-2:], "\\")
}
