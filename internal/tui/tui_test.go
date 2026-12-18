package tui

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/safety"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func keys(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }

var (
	space = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	enter = tea.KeyMsg{Type: tea.KeyEnter}
	esc   = tea.KeyMsg{Type: tea.KeyEsc}
	ctrlC = tea.KeyMsg{Type: tea.KeyCtrlC}
	ctrlD = tea.KeyMsg{Type: tea.KeyCtrlD}
	ctrlR = tea.KeyMsg{Type: tea.KeyCtrlR}
	down  = tea.KeyMsg{Type: tea.KeyDown}
)

func feed[M tea.Model](m M, msgs ...tea.Msg) M {
	var model tea.Model = m
	for _, msg := range msgs {
		model, _ = model.Update(msg)
	}
	return model.(M)
}

func TestMaskedInputNeverRendersSecret(t *testing.T) {
	m := newLine("API key › ", false, nil)
	m.secret = true
	m = feed(m, tea.WindowSizeMsg{Width: 14}, keys("hidden"), ctrlR, tea.KeyMsg{Type: tea.KeyUp}, tea.KeyMsg{Type: tea.KeyLeft})
	for _, frame := range []lineModel{m, feed(m, enter), feed(m, ctrlC)} {
		view := frame.View()
		if frame.searching || strings.ContainsAny(view, "hidn") || strings.Count(view, "•") != 6 {
			t.Error("key visible or mask missing")
		}
	}
	if feed(m, enter).value() != "hidden" || !errors.Is(feed(m, ctrlC).err, ErrCanceled) {
		t.Error("masked input submit or cancel failed")
	}
}

func TestFuzzy(t *testing.T) {
	for _, tc := range []struct {
		q, s string
		want bool
	}{
		{"gst", "git status", true},
		{"GS", "git status", true},
		{"", "anything", true},
		{"sg", "git status", false}, // order matters
		{"zz", "git status", false},
		{"dkr", "docker ps", true},
	} {
		if got := fuzzy(tc.q, tc.s); got != tc.want {
			t.Errorf("fuzzy(%q, %q) = %v", tc.q, tc.s, got)
		}
	}
}

func TestIdlePromptKeys(t *testing.T) {
	m := feed(newLine("> ", true, nil), keys("ls -la"), ctrlC)
	if m.done || m.value() != "" {
		t.Fatal("Ctrl+C at the idle prompt must clear the line and keep running")
	}
	m = feed(m, ctrlD)
	if !m.done || !errors.Is(m.err, io.EOF) {
		t.Fatal("Ctrl+D on an empty line must exit")
	}
	m = feed(newLine("> ", true, nil), keys("x"), ctrlD)
	if m.done {
		t.Fatal("Ctrl+D on a non-empty line must not exit")
	}
	m = feed(newLine("> ", true, nil), keys("pwd"), enter)
	if !m.done || m.err != nil || m.value() != "pwd" {
		t.Fatal("Enter must submit the line")
	}
}

func TestApprovalCtrlCCancels(t *testing.T) {
	// An empty answer means yes at [Y/n], so Ctrl+C must never look empty.
	m := feed(newLine("[Y/n]: ", false, nil), ctrlC)
	if !m.done || !errors.Is(m.err, ErrCanceled) {
		t.Fatal("Ctrl+C in an approval prompt must cancel")
	}
}

func TestHistorySearch(t *testing.T) {
	loads := 0
	history := func() []string { loads++; return []string{"git status", "docker ps", "git stash"} }
	m := feed(newLine("> ", true, history), ctrlR)
	if !m.searching || m.history[m.hit] != "git stash" {
		t.Fatal("Ctrl+R must start at the newest entry")
	}
	m = feed(m, keys("gst"))
	if m.history[m.hit] != "git stash" {
		t.Fatalf("newest fuzzy match: got %q", m.history[m.hit])
	}
	m = feed(m, ctrlR)
	if m.history[m.hit] != "git status" {
		t.Fatalf("Ctrl+R again must step to an older match: got %q", m.history[m.hit])
	}
	m = feed(m, enter)
	if m.searching || m.done || m.value() != "git status" {
		t.Fatal("Enter must accept the match into the line without running it")
	}
	m = feed(m, ctrlR, keys("zzz"))
	if m.hit != -1 || !strings.Contains(m.View(), "failing") {
		t.Fatal("no match must be reported")
	}
	m = feed(m, esc)
	if m.searching || m.value() != "git status" {
		t.Fatal("Esc must leave search and keep the line")
	}
	if loads != 1 {
		t.Fatalf("history loaded %d times, want 1", loads)
	}
}

func TestPicker(t *testing.T) {
	rows := []string{"c1 api", "c2 worker", "c3 redis"}
	m := feed(newPicker("Select", rows, []bool{true, false, true}), down, space, enter)
	if !m.done || m.canceled || !slices.Equal(m.Selected(), []int{0, 1, 2}) {
		t.Fatalf("toggle: %v", m.Selected())
	}
	m = feed(newPicker("Select", rows, nil), keys("a"))
	if !slices.Equal(m.Selected(), []int{0, 1, 2}) {
		t.Fatal("a must select all")
	}
	m = feed(m, keys("a"))
	if len(m.Selected()) != 0 {
		t.Fatal("a again must clear all")
	}
	for _, k := range []tea.KeyMsg{esc, ctrlC} {
		if m := feed(newPicker("Select", rows, []bool{true}), k); !m.canceled {
			t.Fatalf("%v must cancel", k)
		}
	}
	m = feed(newPicker("Select", nil, nil), space, down, enter)
	if len(m.Selected()) != 0 {
		t.Fatal("empty picker must select nothing")
	}
}

func TestPickerSanitizesUntrustedRows(t *testing.T) {
	m := newPicker("Select", []string{"evil\x1b[2J\x1b]0;pwn\x07\u202Eexe.txt\nrow"}, nil)
	view := m.View()
	for _, bad := range []string{"\x1b[2J", "\x1b]0;", "\x07", "\u202E", "txt\nrow"} {
		if strings.Contains(view, bad) {
			t.Fatalf("control sequence %q reached the terminal", bad)
		}
	}
}

func TestPickerWindowsLongLists(t *testing.T) {
	rows := make([]string, 200)
	for i := range rows {
		rows[i] = "row"
	}
	m := feed(newPicker("Select", rows, nil), tea.WindowSizeMsg{Width: 80, Height: 10})
	if n := strings.Count(m.View(), "[ ]"); n > 10 {
		t.Fatalf("frame shows %d rows, taller than the terminal", n)
	}
}

func TestSpinnerCtrlCCancels(t *testing.T) {
	canceled := false
	m := spinModel{cancel: func() { canceled = true }}
	m = feed(m, ctrlC)
	if !canceled || !errors.Is(m.err, context.Canceled) || !m.done {
		t.Fatal("Ctrl+C must cancel the request context")
	}
	if m := feed(spinModel{}, spinDone{io.ErrUnexpectedEOF}); !errors.Is(m.err, io.ErrUnexpectedEOF) {
		t.Fatal("result error lost")
	}
}

func TestCardAndBadge(t *testing.T) {
	card := Card(safety.RiskMutating, "Proposed: docker stop 'a b'", "", "two\nlines")
	for _, line := range strings.Split(strings.TrimSuffix(card, "\n"), "\n") {
		if !strings.HasPrefix(line, "│") {
			t.Fatalf("line without left bar: %q", line)
		}
		if strings.HasSuffix(line, "│") && line != "│" {
			t.Fatalf("right border breaks copy-paste: %q", line)
		}
	}
	if !strings.Contains(card, "docker stop 'a b'") {
		t.Fatal("command altered")
	}
	// Never color-only: the tier text is always present.
	for _, tier := range []safety.RiskTier{safety.RiskReadOnly, safety.RiskMutating, safety.RiskDestructive, safety.RiskUnknownEscalated} {
		if !strings.Contains(Badge(tier), "["+string(tier)+"]") {
			t.Fatalf("badge for %s lacks text", tier)
		}
	}
}

func TestLineEditing(t *testing.T) {
	left := tea.KeyMsg{Type: tea.KeyLeft}
	right := tea.KeyMsg{Type: tea.KeyRight}
	// "gti" -> "git": Home, past "g", delete "t", past "i", type "t".
	m := feed(newLine("> ", true, nil), keys("gti status"), tea.KeyMsg{Type: tea.KeyHome},
		right, tea.KeyMsg{Type: tea.KeyDelete}, right, keys("t"))
	if m.value() != "git status" {
		t.Fatalf("cursor editing: %q", m.value())
	}
	m = feed(m, tea.KeyMsg{Type: tea.KeyEnd}, tea.KeyMsg{Type: tea.KeyBackspace}, keys("s"), tea.KeyMsg{Type: tea.KeyCtrlW})
	if m.value() != "git " {
		t.Fatalf("ctrl+w: %q", m.value())
	}
	m = feed(newLine("> ", true, nil), keys("abc"), left, tea.KeyMsg{Type: tea.KeyCtrlK})
	if m.value() != "ab" {
		t.Fatalf("ctrl+k: %q", m.value())
	}
	m = feed(m, left, tea.KeyMsg{Type: tea.KeyCtrlU})
	if m.value() != "b" || m.cur != 0 {
		t.Fatalf("ctrl+u: %q", m.value())
	}
	// Pasted control characters never reach the line.
	m = feed(newLine("> ", true, nil), tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("ls\n\x1b[2Jrm"), Paste: true})
	if m.value() != "ls\n[2Jrm" {
		t.Fatalf("paste: %q", m.value())
	}
	m = feed(newLine("> ", true, nil), tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(strings.Repeat("x", maxLine+10))})
	if len(m.buf) != maxLine {
		t.Fatalf("line length %d not bounded", len(m.buf))
	}
}

func TestMultilinePaste(t *testing.T) {
	for _, parts := range [][]string{{"echo one\r\n", "echo two"}, {"echo one", "\r\necho two"}, {"echo one\r", "\n", "echo two"}} {
		m := newPrompt(LineOptions{})
		for _, part := range parts {
			m = feed(m, tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune(part)})
		}
		if m.done || m.value() != "echo one\necho two" {
			t.Fatalf("split paste %q produced %q", parts, m.value())
		}
	}
	for _, sep := range []string{"\n", "\r", "\r\n"} {
		paste := tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("$key = \"abc\"" + sep + "$res = 123" + sep)}
		m := feed(newPrompt(LineOptions{}), paste)
		if m.done || m.value() != "$key = \"abc\"\n$res = 123" || m.cur != len(m.buf) {
			t.Fatalf("paste %q: %q done=%t", sep, m.value(), m.done)
		}
		if !feed(m, enter).done {
			t.Fatal("explicit Enter did not submit")
		}
		paste.Runes = []rune("y" + sep)
		pastedEnter := tea.KeyMsg{Type: tea.KeyEnter, Paste: true, Runes: []rune(sep)}
		for _, secret := range []bool{false, true} {
			answer := newLine("", false, nil)
			answer.secret = secret
			answer = feed(answer, paste, pastedEnter)
			if answer.done || answer.value() != "y" || secret && strings.Contains(answer.View(), "y") {
				t.Fatal("paste submitted, corrupted or revealed an answer")
			}
		}
		picker := feed(newPicker("", []string{"a"}, nil), tea.KeyMsg{Type: tea.KeySpace, Paste: true}, pastedEnter)
		if picker.done || len(picker.Selected()) != 0 {
			t.Fatal("paste changed the picker")
		}
	}
}

func TestTypeaheadNewlineSubmits(t *testing.T) {
	// Keys typed before raw mode arrive cooked: Enter's \r became \n (Ctrl+J).
	ctrlJ := tea.KeyMsg{Type: tea.KeyCtrlJ}
	if m := feed(newLine("> ", true, nil), keys(":quit"), ctrlJ); !m.done || m.value() != ":quit" {
		t.Fatal("typed-ahead line did not submit")
	}
	// A stray Enter typed during Phase 1 or a running command must not
	// confirm targets or answer an approval ([Y/n] empty means yes).
	if m := feed(newPicker("Select", []string{"a"}, []bool{true}), ctrlJ); m.done {
		t.Fatal("typed-ahead newline confirmed the picker")
	}
	if m := feed(newLine("[Y/n]: ", false, nil), ctrlJ); m.done {
		t.Fatal("typed-ahead newline answered an approval")
	}
}

func TestHistoryDropsControlCharacters(t *testing.T) {
	history := func() []string { return []string{"ls", "echo \x1b[2Jhidden", "pwd"} }
	m := feed(newLine("> ", true, history), ctrlR)
	if len(m.history) != 2 || m.history[0] != "ls" || m.history[1] != "pwd" {
		t.Fatalf("history: %q", m.history)
	}
}

func TestLongLineWrapsInsteadOfClipping(t *testing.T) {
	m := feed(newLine("> ", true, nil), tea.WindowSizeMsg{Width: 10}, keys(strings.Repeat("abcde", 5)))
	for _, line := range strings.Split(m.View(), "\n") {
		if w := lipglossWidth(line); w > 10 {
			t.Fatalf("line %q is %d cells wide, wider than the terminal", line, w)
		}
	}
	if m = feed(m, enter); strings.ReplaceAll(strings.TrimSuffix(m.View(), "\n"), "\n", "") != "> "+strings.Repeat("abcde", 5) {
		t.Fatalf("final frame lost input: %q", m.View())
	}
}

func lipglossWidth(s string) int { return lipgloss.Width(s) }

// Pasted scripts keep their shape: heredoc bodies stay data, comments end at
// the newline, compound commands and pipelines stay valid, and backslash
// continuations join. Blank lines and CRLF survive as single breaks.
func TestPasteKeepsShellStructure(t *testing.T) {
	for _, tc := range []struct{ paste, want string }{
		{"cat <<EOF\nhello\nEOF", "cat <<EOF\nhello\nEOF"},
		{"# build the project\ngo build ./...", "# build the project\ngo build ./..."},
		{"if true; then\n  echo yes\nfi", "if true; then\n  echo yes\nfi"},
		{"ls |\n  wc -l", "ls |\n  wc -l"},
		{"docker run \\\n  --rm \\\n  alpine ls", "docker run   --rm   alpine ls"},
		{"echo a\\\\\necho b", "echo a\\\\\necho b"},
		{"a\r\n\r\nb\r\n", "a\n\nb"},
		{"\n\nls", "ls"},
	} {
		m := feed(newPrompt(LineOptions{}), tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune(tc.paste)})
		if m.done || m.value() != tc.want {
			t.Errorf("paste %q = %q, want %q", tc.paste, m.value(), tc.want)
		}
	}
	// A continuation split across two console reads still joins.
	m := feed(newPrompt(LineOptions{}), tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("make \\\n")},
		tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("all")})
	if m.value() != "make all" {
		t.Errorf("split continuation: %q", m.value())
	}
	// Rendering a multi-line buffer never panics and shows each line.
	m = feed(newPrompt(LineOptions{Prompt: "> "}), tea.WindowSizeMsg{Width: 20}, tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("echo one\necho two")}, tea.KeyMsg{Type: tea.KeyLeft})
	if v := m.View(); !strings.Contains(v, "echo one\n") || !strings.Contains(v, "echo tw") {
		t.Errorf("view %q", v)
	}
	// Answers and secrets never take newlines.
	for _, secret := range []bool{false, true} {
		a := newLine("", false, nil)
		a.secret = secret
		a = feed(a, tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("ab\ncd")})
		if a.value() != "abcd" || a.done {
			t.Errorf("answer secret=%t: %q", secret, a.value())
		}
	}
}

// Batch 2 (#17): rows clip by display cells, not runes, so wide CJK and
// emoji text stays inside an 80-column terminal.
func TestPickerClipsByDisplayWidth(t *testing.T) {
	for _, row := range []string{strings.Repeat("日本語", 40), strings.Repeat("🎉x", 60), strings.Repeat("a", 300), "short"} {
		p := feed(newPicker(row, []string{row}, nil), tea.WindowSizeMsg{Width: 80, Height: 24})
		for _, line := range strings.Split(p.View(), "\n") {
			if w := lipgloss.Width(line); w > 80 {
				t.Fatalf("line %d cells wide: %q", w, line)
			}
		}
		if got := p.clip(row); row == "short" && got != row {
			t.Fatalf("short row changed: %q", got)
		}
	}
}
