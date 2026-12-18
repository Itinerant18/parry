package tui

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// ErrCanceled reports Ctrl+C or Esc in an approval prompt or the picker.
var ErrCanceled = errors.New("canceled")

// maxLine bounds a typed or pasted line.
const maxLine = 8192

// ponytail: a small rune-buffer editor instead of bubbles/textinput, which
// pulls in atotto/clipboard. Its package init probes PATH for xclip/xsel/
// wl-copy and cost ~576 ms per launch on WSL (Windows PATH entries on 9p),
// breaking the <15 ms startup budget. Add clipboard yank if users ask.
type lineModel struct {
	prompt     string
	buf        []rune
	cur        int             // cursor index into buf
	width      int             // terminal columns; 0 until the first WindowSizeMsg
	idle       bool            // the main prompt: Ctrl+C clears instead of canceling
	pasteBreak int             // pasted newlines not yet inserted (deferred until more text)
	pasteCR    bool            // the last pasted rune was \r, so a following \n is the same break
	secret     bool            // mask every frame, including submit and cancel
	load       func() []string // history, loaded on the first Ctrl+R only
	history    []string        // oldest first
	searching  bool
	query      string
	hit        int // index into history, -1 when nothing matches
	done       bool
	err        error

	// Up/Down recall: pos indexes history (len = the draft line), -1 until
	// the first recall; draft keeps the line that was being typed.
	pos   int
	draft string

	end      string              // printed after the live tag, e.g. "❯ "
	tag      func(string) string // live route pill for the current text
	complete func(line string, cur int) (string, int, []string)
	cands    []string // Tab candidates shown under the line until the next key
	refresh  <-chan struct{}
}

// LineOptions configures the main prompt. Prompt and End surround the live
// Tag; History (oldest first) feeds Up/Down and Ctrl+R; Complete serves Tab.
type LineOptions struct {
	Prompt, End string
	Tag         func(line string) string
	History     func() []string
	Complete    func(line string, cur int) (string, int, []string)
	// Refresh, when it closes, repaints once (the live tag may change when
	// a background index becomes ready).
	Refresh <-chan struct{}
}

type refreshMsg struct{}

func newLine(prompt string, idle bool, history func() []string) lineModel {
	return lineModel{prompt: prompt, idle: idle, load: history, hit: -1, pos: -1}
}

func newPrompt(o LineOptions) lineModel {
	m := newLine(o.Prompt, true, o.History)
	m.end, m.tag, m.complete, m.refresh = o.End, o.Tag, o.Complete, o.Refresh
	return m
}

func (m *lineModel) loadHistory() bool {
	if m.load == nil {
		return false
	}
	if m.history == nil {
		m.history = []string{}
		for _, h := range m.load() {
			// Recalled lines skip insert's filter; drop any carrying
			// control characters instead of showing them.
			if h == Sanitize(h) {
				m.history = append(m.history, h)
			}
		}
	}
	return true
}

// recall steps through history; stepping past the newest entry restores
// the draft that was being typed.
func (m *lineModel) recall(step int) {
	if !m.loadHistory() || len(m.history) == 0 {
		return
	}
	if m.pos < 0 {
		m.pos, m.draft = len(m.history), m.value()
	}
	next := min(max(m.pos+step, 0), len(m.history))
	if next == m.pos {
		return
	}
	m.pos = next
	if m.pos == len(m.history) {
		m.set(m.draft)
	} else {
		m.set(m.history[m.pos])
	}
}

func (m lineModel) value() string { return string(m.buf) }

func (m *lineModel) set(s string) {
	m.buf = []rune(s)
	m.cur = len(m.buf)
}

func (m lineModel) Init() tea.Cmd {
	if m.refresh == nil {
		return nil
	}
	ch := m.refresh
	return func() tea.Msg { <-ch; return refreshMsg{} }
}

func (m lineModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if size, ok := msg.(tea.WindowSizeMsg); ok {
		m.width = size.Width
		return m, nil
	}
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	// Paste is text even if a backend labels the event Enter, Tab or a
	// shortcut. Never let a paste answer an approval or submit a secret.
	if key.Paste {
		key.Type = tea.KeyRunes
	}
	if key.Type != tea.KeyRunes && key.Type != tea.KeySpace {
		m.pasteBreak, m.pasteCR = 0, false
	}
	if m.searching {
		return m.updateSearch(key)
	}
	m.cands = nil
	switch key.Type {
	case tea.KeyUp, tea.KeyCtrlP:
		m.recall(-1)
	case tea.KeyDown, tea.KeyCtrlN:
		m.recall(1)
	case tea.KeyTab:
		if m.complete != nil {
			line, cur, cands := m.complete(m.value(), m.cur)
			m.buf = []rune(line)
			m.cur = min(max(cur, 0), len(m.buf))
			if len(cands) > 1 {
				m.cands = cands
			}
		}
	case tea.KeyEnter:
		m.done = true
		return m, tea.Quit
	case tea.KeyCtrlJ:
		// \n: Enter typed ahead in cooked mode (ICRNL). Honor it only at
		// the idle prompt. A stray Enter pressed while a command or Phase 1
		// ran must never answer an approval, where empty can mean yes.
		if m.idle {
			m.done = true
			return m, tea.Quit
		}
	case tea.KeyCtrlC:
		if m.idle {
			m.set("")
			m.pos = -1
			return m, nil
		}
		m.done, m.err = true, ErrCanceled
		return m, tea.Quit
	case tea.KeyCtrlD:
		if len(m.buf) == 0 {
			m.done, m.err = true, io.EOF
			return m, tea.Quit
		}
		m.deleteAt(m.cur)
	case tea.KeyCtrlR:
		if m.loadHistory() {
			m.searching, m.query = true, ""
			m.hit = m.find(len(m.history) - 1)
		}
	case tea.KeyRunes, tea.KeySpace:
		m.insert(key.Runes)
	case tea.KeyBackspace, tea.KeyCtrlH:
		if m.cur > 0 {
			m.cur--
			m.deleteAt(m.cur)
		}
	case tea.KeyDelete:
		m.deleteAt(m.cur)
	case tea.KeyLeft, tea.KeyCtrlB:
		m.cur = max(m.cur-1, 0)
	case tea.KeyRight, tea.KeyCtrlF:
		m.cur = min(m.cur+1, len(m.buf))
	case tea.KeyHome, tea.KeyCtrlA:
		m.cur = 0
	case tea.KeyEnd, tea.KeyCtrlE:
		m.cur = len(m.buf)
	case tea.KeyCtrlU:
		m.buf, m.cur = append([]rune{}, m.buf[m.cur:]...), 0
	case tea.KeyCtrlK:
		m.buf = m.buf[:m.cur]
	case tea.KeyCtrlW:
		start := m.cur
		for start > 0 && m.buf[start-1] == ' ' {
			start--
		}
		for start > 0 && m.buf[start-1] != ' ' {
			start--
		}
		m.buf = append(m.buf[:start:start], m.buf[m.cur:]...)
		m.cur = start
	}
	return m, nil
}

// insert adds typed or pasted runes at the cursor. At the main prompt a
// pasted multi-line command keeps its newlines, so heredocs, comments,
// pipelines and compound commands reach the shell exactly as written. A
// backslash (or a PowerShell backtick) before a newline is a continuation and
// is joined. A newline is inserted only once more text follows, even across
// reads, so a trailing clipboard newline never acts like Enter. Answers,
// secrets and pickers never take newlines.
func (m *lineModel) insert(rs []rune) {
	clean := make([]rune, 0, min(len(rs), maxLine))
	multiline := m.idle && !m.secret
	for _, r := range rs {
		if len(clean) >= maxLine-len(m.buf) {
			break
		}
		switch {
		case r == '\n' && m.pasteCR:
			m.pasteCR = false // \r\n is one line break
		case r == '\r' || r == '\n':
			m.pasteCR = r == '\r'
			if multiline && m.cur+len(clean) > 0 {
				m.pasteBreak++
			}
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			m.pasteCR = false
			continue
		default:
			m.pasteCR = false
			for ; m.pasteBreak > 0; m.pasteBreak-- {
				if m.continuation(&clean) {
					continue
				}
				clean = append(clean, '\n')
			}
			clean = append(clean, r)
		}
	}
	clean = clean[:max(min(len(clean), maxLine-len(m.buf)), 0)]
	m.buf = append(m.buf[:m.cur], append(clean, m.buf[m.cur:]...)...)
	m.cur += len(clean)
}

// continuation removes a line-continuation marker before a pasted newline
// and reports whether it did. An escaped backslash (\\) is not a marker.
func (m *lineModel) continuation(clean *[]rune) bool {
	prev := func(i int) rune {
		if n := len(*clean); i < n {
			return (*clean)[n-1-i]
		} else if j := m.cur - 1 - (i - n); j >= 0 {
			return m.buf[j]
		}
		return 0
	}
	last := prev(0)
	marker := last == '\\' && prev(1) != '\\'
	if runtime.GOOS == "windows" {
		marker = marker || last == '`'
	}
	if !marker {
		return false
	}
	if n := len(*clean); n > 0 {
		*clean = (*clean)[:n-1]
	} else {
		m.deleteAt(m.cur - 1)
		m.cur--
	}
	return true
}

func (m *lineModel) deleteAt(i int) {
	if i >= 0 && i < len(m.buf) {
		m.buf = append(m.buf[:i], m.buf[i+1:]...)
	}
}

func (m lineModel) updateSearch(key tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch key.Type {
	case tea.KeyCtrlR:
		if m.hit > 0 {
			if next := m.find(m.hit - 1); next >= 0 {
				m.hit = next
			}
		}
	case tea.KeyEnter, tea.KeyCtrlJ, tea.KeyTab:
		// Accept into the line without running it; Enter again executes.
		if m.hit >= 0 {
			m.set(m.history[m.hit])
			m.pos = -1
		}
		m.searching = false
	case tea.KeyEsc, tea.KeyCtrlC, tea.KeyCtrlG:
		m.searching = false
	case tea.KeyBackspace:
		if m.query != "" {
			_, size := utf8.DecodeLastRuneInString(m.query)
			m.query = m.query[:len(m.query)-size]
			m.hit = m.find(len(m.history) - 1)
		}
	case tea.KeyRunes, tea.KeySpace:
		m.query += Sanitize(string(key.Runes))
		m.hit = m.find(len(m.history) - 1)
	}
	return m, nil
}

// find returns the newest history index at or before from that fuzzily
// matches the query, or -1.
func (m lineModel) find(from int) int {
	for i := min(from, len(m.history)-1); i >= 0; i-- {
		if fuzzy(m.query, m.history[i]) {
			return i
		}
	}
	return -1
}

// fuzzy is a case-insensitive subsequence match: "gst" matches "git status".
func fuzzy(query, s string) bool {
	s = strings.ToLower(s)
	for _, r := range strings.ToLower(query) {
		i := strings.IndexRune(s, r)
		if i < 0 {
			return false
		}
		s = s[i+utf8.RuneLen(r):]
	}
	return true
}

// The cursor is raw SGR 7 (reverse video), not a lipgloss style: lipgloss
// strips all attributes under NO_COLOR, and reverse video is not color.
func cursorCell(ch string) string { return "\x1b[7m" + ch + "\x1b[27m" }

func (m lineModel) View() string {
	if m.done {
		// The final frame stays in scrollback as the echoed input line.
		if m.err != nil && !errors.Is(m.err, io.EOF) {
			return m.render(false) + Dim("^C") + "\n"
		}
		return m.render(false) + "\n"
	}
	if m.searching {
		match, label := "", "reverse-i-search"
		if m.hit >= 0 {
			match = m.history[m.hit]
		} else if m.query != "" {
			label = "failing reverse-i-search"
		}
		return Dim("("+label+")") + "'" + m.query + "': " + match
	}
	if len(m.cands) > 0 {
		return m.render(true) + "\n" + m.candidates()
	}
	return m.render(true)
}

// candidates lists Tab matches on at most two terminal lines.
func (m lineModel) candidates() string {
	width := m.width
	if width <= 0 {
		width = 80
	}
	var b strings.Builder
	col, lines := 0, 1
	for i, c := range m.cands {
		c = Sanitize(c)
		w := lipgloss.Width(c) + 2
		if col+w > width {
			if lines == 2 {
				fmt.Fprintf(&b, "… +%d", len(m.cands)-i)
				break
			}
			b.WriteByte('\n')
			col, lines = 0, lines+1
		}
		b.WriteString(c + "  ")
		col += w
	}
	return Dim(strings.TrimRight(b.String(), " "))
}

// render hard-wraps the line at the terminal width: Bubble Tea's inline
// renderer clips lines at the edge, which would hide part of a long command.
func (m lineModel) render(cursor bool) string {
	var b strings.Builder
	prompt := m.prompt
	if m.tag != nil {
		prompt += m.tag(m.value()) + m.end
	}
	b.WriteString(prompt)
	col := lipgloss.Width(prompt)
	n := len(m.buf)
	if cursor && m.cur == n {
		n++ // a cell for the cursor after the last rune
	}
	for i := range n {
		ch := " "
		if i < len(m.buf) {
			if m.secret {
				ch = "•"
			} else {
				ch = string(m.buf[i])
			}
		}
		if ch == "\n" {
			// A pasted multi-line command: continue on the next row.
			if cursor && i == m.cur {
				b.WriteString(cursorCell(" "))
			}
			b.WriteString("\n")
			col = 0
			continue
		}
		w := lipgloss.Width(ch)
		if m.width > 0 && col+w > m.width {
			b.WriteByte('\n')
			col = 0
		}
		if cursor && i == m.cur {
			ch = cursorCell(ch)
		}
		b.WriteString(ch)
		col += w
	}
	return b.String()
}

// ReadLine reads one line in raw mode. idle selects main-prompt behavior:
// Ctrl+C clears the line, Ctrl+D on an empty line returns io.EOF and Ctrl+R
// searches history. Otherwise Ctrl+C returns ErrCanceled.
func ReadLine(prompt string, idle bool, history func() []string) (string, error) {
	if !idle {
		// Answers must be typed after the question is visible. The idle
		// prompt keeps typeahead: that is the user starting the next command.
		drainInput()
	}
	return run(newLine(prompt, idle, history))
}

// ReadSecret has no history, completion, route tag or cooked-mode fallback.
func ReadSecret(prompt string) (string, error) {
	drainInput()
	m := newLine(prompt, false, nil)
	m.secret = true
	return run(m)
}

// ReadPrompt reads the main prompt line with history recall, Tab
// completion and a live tag. It never drains typeahead: that is the user
// starting the next command.
func ReadPrompt(o LineOptions) (string, error) { return run(newPrompt(o)) }

func run(m lineModel) (string, error) {
	res, err := runEditor(m)
	if err != nil {
		return "", err
	}
	out := res.(lineModel)
	return out.value(), out.err
}
