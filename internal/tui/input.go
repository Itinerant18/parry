package tui

import (
	"errors"
	"io"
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
	prompt    string
	buf       []rune
	cur       int             // cursor index into buf
	width     int             // terminal columns; 0 until the first WindowSizeMsg
	idle      bool            // the main prompt: Ctrl+C clears instead of canceling
	load      func() []string // history, loaded on the first Ctrl+R only
	history   []string        // oldest first
	searching bool
	query     string
	hit       int // index into history, -1 when nothing matches
	done      bool
	err       error
}

func newLine(prompt string, idle bool, history func() []string) lineModel {
	return lineModel{prompt: prompt, idle: idle, load: history, hit: -1}
}

func (m lineModel) value() string { return string(m.buf) }

func (m *lineModel) set(s string) {
	m.buf = []rune(s)
	m.cur = len(m.buf)
}

func (m lineModel) Init() tea.Cmd { return nil }

func (m lineModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if size, ok := msg.(tea.WindowSizeMsg); ok {
		m.width = size.Width
		return m, nil
	}
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if m.searching {
		return m.updateSearch(key)
	}
	switch key.Type {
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
		if m.load != nil {
			if m.history == nil {
				m.history = []string{}
				for _, h := range m.load() {
					// Recalled lines skip insert's filter; drop any
					// carrying control characters instead of showing them.
					if h == Sanitize(h) {
						m.history = append(m.history, h)
					}
				}
			}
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

// insert adds typed or pasted runes at the cursor. Control characters
// (pasted newlines, escapes) are dropped: one line is one command.
func (m *lineModel) insert(rs []rune) {
	clean := make([]rune, 0, len(rs))
	for _, r := range rs {
		if !unicode.IsControl(r) {
			clean = append(clean, r)
		}
	}
	clean = clean[:max(min(len(clean), maxLine-len(m.buf)), 0)]
	m.buf = append(m.buf[:m.cur], append(clean, m.buf[m.cur:]...)...)
	m.cur += len(clean)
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
		m.query += string(key.Runes)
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
	return m.render(true)
}

// render hard-wraps the line at the terminal width: Bubble Tea's inline
// renderer clips lines at the edge, which would hide part of a long command.
func (m lineModel) render(cursor bool) string {
	var b strings.Builder
	b.WriteString(m.prompt)
	col := lipgloss.Width(m.prompt)
	n := len(m.buf)
	if cursor && m.cur == n {
		n++ // a cell for the cursor after the last rune
	}
	for i := range n {
		ch := " "
		if i < len(m.buf) {
			ch = string(m.buf[i])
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
	res, err := tea.NewProgram(newLine(prompt, idle, history)).Run()
	if err != nil {
		return "", err
	}
	m := res.(lineModel)
	return m.value(), m.err
}
