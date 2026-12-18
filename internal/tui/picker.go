package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type pickerModel struct {
	header   string
	rows     []string // sanitized on construction
	checked  []bool
	cursor   int
	width    int
	height   int
	done     bool
	canceled bool
}

func newPicker(header string, rows []string, preselected []bool) pickerModel {
	m := pickerModel{header: Sanitize(header), checked: make([]bool, len(rows)), width: MaxWidth, height: 20}
	for i, r := range rows {
		m.rows = append(m.rows, Sanitize(r))
		m.checked[i] = i < len(preselected) && preselected[i]
	}
	return m
}

func (m pickerModel) Init() tea.Cmd { return nil }

func (m pickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = min(msg.Width, MaxWidth), msg.Height
	case tea.KeyMsg:
		if msg.Paste {
			return m, nil
		}
		switch msg.String() {
		case "up", "k":
			m.cursor = max(m.cursor-1, 0)
		case "down", "j":
			m.cursor = min(m.cursor+1, len(m.rows)-1)
		case " ":
			if len(m.rows) > 0 {
				m.checked[m.cursor] = !m.checked[m.cursor]
			}
		case "a":
			all := !allTrue(m.checked)
			for i := range m.checked {
				m.checked[i] = all
			}
		case "enter":
			m.done = true
			return m, tea.Quit
		case "esc", "ctrl+c", "q":
			m.done, m.canceled = true, true
			return m, tea.Quit
		}
	}
	return m, nil
}

func allTrue(b []bool) bool {
	for _, v := range b {
		if !v {
			return false
		}
	}
	return true
}

func (m pickerModel) View() string {
	var b strings.Builder
	// The inline renderer clips at the terminal edge: keep every line
	// within the width.
	b.WriteString(Bold(m.clip(m.header)))
	if m.done {
		// Leave a compact record of the decision in scrollback.
		if m.canceled {
			fmt.Fprintf(&b, "\n  %s\n", Warn("canceled"))
			return b.String()
		}
		fmt.Fprintf(&b, "\n  %d selected\n", len(m.Selected()))
		for _, i := range m.Selected() {
			fmt.Fprintf(&b, "  [x] %s\n", m.clip(m.rows[i]))
		}
		return b.String()
	}
	fmt.Fprintf(&b, "\n%s\n", Dim(m.clip("  Space: toggle · a: all · Enter: confirm · Esc: cancel")))
	// Keep the inline frame shorter than the terminal: show a window
	// around the cursor.
	visible := max(m.height-4, 3)
	start := min(max(m.cursor-visible/2, 0), max(len(m.rows)-visible, 0))
	end := min(start+visible, len(m.rows))
	for i := start; i < end; i++ {
		pointer, box := "  ", "[ ]"
		if i == m.cursor {
			pointer = Accent("❯ ")
		}
		if m.checked[i] {
			box = OK("[x]")
		}
		fmt.Fprintf(&b, "%s%s %s\n", pointer, box, m.clip(m.rows[i]))
	}
	if end-start < len(m.rows) {
		fmt.Fprintf(&b, "%s\n", Dim(fmt.Sprintf("  %d/%d", m.cursor+1, len(m.rows))))
	}
	return b.String()
}

// clip truncates a sanitized row to the window width in terminal cells, so
// wide CJK and emoji runes (two cells each) cannot overflow the line.
func (m pickerModel) clip(s string) string {
	limit := max(m.width-8, 20)
	if lipgloss.Width(s) <= limit {
		return s
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		w := lipgloss.Width(string(r))
		if used+w > limit-1 {
			break
		}
		b.WriteRune(r)
		used += w
	}
	return b.String() + "…"
}

// Selected returns checked row indexes in display order.
func (m pickerModel) Selected() []int {
	var out []int
	for i, c := range m.checked {
		if c {
			out = append(out, i)
		}
	}
	return out
}

// Pick shows a checkbox list and returns the selected row indexes, or
// ErrCanceled. Rows are untrusted and are sanitized before display; the
// caller maps indexes back to its own validated targets.
func Pick(header string, rows []string, preselected []bool) ([]int, error) {
	// Keys pressed while Phase 1 ran must not move or toggle unseen rows.
	drainInput()
	res, err := runEditor(newPicker(header, rows, preselected))
	if err != nil {
		return nil, err
	}
	m := res.(pickerModel)
	if m.canceled {
		return nil, ErrCanceled
	}
	return m.Selected(), nil
}
