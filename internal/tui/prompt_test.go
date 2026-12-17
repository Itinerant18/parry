package tui

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

var (
	up  = tea.KeyMsg{Type: tea.KeyUp}
	tab = tea.KeyMsg{Type: tea.KeyTab}
)

func TestHistoryRecallKeepsDraft(t *testing.T) {
	loads := 0
	history := func() []string { loads++; return []string{"git status", "ls\x1b[2J", "make test"} }
	m := feed(newPrompt(LineOptions{Prompt: "> ", History: history}), keys("half"), up)
	if m.value() != "make test" {
		t.Fatalf("Up recalls newest: %q", m.value())
	}
	m = feed(m, up, up, up) // control-char entry dropped; stops at oldest
	if m.value() != "git status" {
		t.Fatalf("Up stops at oldest: %q", m.value())
	}
	m = feed(m, down)
	if m.value() != "make test" {
		t.Fatalf("Down moves newer: %q", m.value())
	}
	m = feed(m, down, down)
	if m.value() != "half" || m.cur != 4 {
		t.Fatalf("Down past newest restores the draft: %q", m.value())
	}
	if loads != 1 {
		t.Fatalf("history loaded %d times, want once", loads)
	}
	// Approval prompts have no history: Up/Down never fill in an answer.
	if a := feed(newLine("[y/N]: ", false, nil), up, down); a.value() != "" {
		t.Fatalf("approval prompt recalled %q", a.value())
	}
}

func TestLiveTagFollowsText(t *testing.T) {
	var seen []string
	tag := func(s string) string { seen = append(seen, s); return "[" + s + "]" }
	m := feed(newPrompt(LineOptions{Prompt: "RW ", End: " ❯ ", Tag: tag}), keys("ls"))
	if got := m.View(); !strings.HasPrefix(got, "RW [ls] ❯ ls") {
		t.Fatalf("view %q", got)
	}
	if RouteTag("ai", false) == RouteTag("shell", false) || RouteTag("shell", true) != "  " {
		t.Fatal("route tags must differ by text and keep width when empty")
	}
	for _, k := range []string{"shell", "ai", "explain", "builtin"} {
		if w := len([]rune(Sanitize(stripANSI(RouteTag(k, false))))); w != 2 {
			t.Errorf("tag %s width %d", k, w)
		}
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestTabCompletesThroughModel(t *testing.T) {
	complete := func(line string, cur int) (string, int, []string) {
		return line + "x", cur + 1, []string{"a", "b"}
	}
	m := feed(newPrompt(LineOptions{Prompt: "> ", Complete: complete}), keys("ab"), tab)
	if m.value() != "abx" || m.cur != 3 || !strings.Contains(m.View(), "a  b") {
		t.Fatalf("tab: %q cur=%d view=%q", m.value(), m.cur, m.View())
	}
	if m = feed(m, keys("y")); len(m.cands) != 0 {
		t.Fatal("candidates clear on the next key")
	}
}

func TestComplete(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"src", "my docs", ".hidden"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"main.go", "main_test.go", "src/app.go", "my docs/a b.txt"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmds := func(p string) []string {
		var out []string
		for _, c := range []string{"git", "gitk", "go"} {
			if strings.HasPrefix(c, p) {
				out = append(out, c)
			}
		}
		return out
	}
	for _, tc := range []struct {
		line, want string
		cands      []string
	}{
		{"cat sr", "cat src/", nil},                                 // directory gets /
		{"cat src/a", "cat src/app.go ", nil},                       // unique file gets a space
		{"cat ma", "cat main", []string{"main.go", "main_test.go"}}, // common prefix + list
		{"cat my", "cat my\\ docs/", nil},                           // spaces escaped
		{"cat my\\ docs/a", "cat my\\ docs/a\\ b.txt ", nil},
		{"cat 'my", "cat 'my docs/", nil}, // stays inside the opened quote
		{"cat 'my docs/a", "cat 'my docs/a b.txt' ", nil},
		{"cat .h", "cat .hidden/", nil},
		{"cat zz", "cat zz", nil},              // no match: unchanged
		{"gi", "git", []string{"git", "gitk"}}, // command position
		{"ls | g", "ls | g", []string{"git", "gitk", "go"}},
		{"go", "go ", nil},
		{"", "", nil},              // no listing of every command
		{"ls src", "ls src/", nil}, // argument: paths, not commands
	} {
		got, cur, cands := Complete(tc.line, len([]rune(tc.line)), dir, cmds)
		if got != tc.want || cur != len([]rune(got)) || !slices.Equal(cands, tc.cands) {
			t.Errorf("Complete(%q) = %q cur=%d cands=%v; want %q %v", tc.line, got, cur, cands, tc.want, tc.cands)
		}
	}
	// Mid-line completion keeps the text after the cursor.
	if got, cur, _ := Complete("cat sr | wc", 6, dir, cmds); got != "cat src/ | wc" || cur != 8 {
		t.Errorf("mid-line: %q %d", got, cur)
	}
	// Hidden entries need a leading dot.
	if _, _, c := Complete("cat ", 4, dir, cmds); slices.Contains(c, ".hidden/") {
		t.Errorf("hidden listed: %v", c)
	}
}

func TestCompleteNeverInsertsControlChars(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a\nmake", "a\x1b[2Jx", "abc"} {
		if runtime.GOOS == "windows" && n != "abc" {
			continue
		} // Windows forbids control bytes in filenames.
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, _, cands := Complete("cat a", 5, dir, nil)
	if got != "cat abc " || cands != nil {
		t.Fatalf("control-char names must be skipped: %q %q", got, cands)
	}
	cmds := func(string) []string { return []string{"evil\nrm"} }
	if got, _, _ := Complete("e", 1, dir, cmds); got != "e" {
		t.Fatalf("control-char command offered: %q", got)
	}
}

func TestRecallResetsAfterClearOrSearch(t *testing.T) {
	history := func() []string { return []string{"one", "two"} }
	m := feed(newPrompt(LineOptions{Prompt: "> ", History: history}), keys("foo"), up, ctrlC, keys("bar"), up, down)
	if m.value() != "bar" {
		t.Fatalf("draft after Ctrl+C clear: %q", m.value())
	}
	m = feed(newPrompt(LineOptions{Prompt: "> ", History: history}), keys("foo"), up, ctrlR, keys("one"), enter, up, down)
	if m.value() != "one" {
		t.Fatalf("draft after Ctrl+R accept: %q", m.value())
	}
}

func TestPillNoColorKeepsBrackets(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if got := Pill("RO"); got != "[RO]" {
		t.Fatalf("no-color pill %q", got)
	}
}

func TestRefreshRepaints(t *testing.T) {
	ch := make(chan struct{})
	close(ch)
	cmd := newPrompt(LineOptions{Prompt: "> ", Refresh: ch}).Init()
	if cmd == nil {
		t.Fatal("refresh needs an init command")
	}
	if _, ok := cmd().(refreshMsg); !ok {
		t.Fatal("refresh message expected")
	}
	if newPrompt(LineOptions{}).Init() != nil {
		t.Fatal("no refresh channel, no command")
	}
}
