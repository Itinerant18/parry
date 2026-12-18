package tui

import (
	"bytes"
	"os"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/sys/windows"
)

// Bubble Tea's default Windows event reader splits a paste into console
// keystrokes. A dedicated console handle selects its VT reader instead,
// which decodes bracketed paste as a single KeyMsg. Cancel this handle's
// pending read before handing stdin to another prompt or foreground app.
func runEditor(m tea.Model) (tea.Model, error) {
	input, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = input.Close() }()
	defer func() { _ = windows.CancelIoEx(windows.Handle(input.Fd()), nil) }()
	line, _ := m.(lineModel)
	reader := &consoleInput{File: input, idle: line.idle}
	return tea.NewProgram(m, tea.WithInput(reader), tea.WithFilter(consoleText)).Run()
}

// Some hosts send a whole burst without paste markers. Keep embedded
// returns in the same edit, including a trailing return in an answer.
// Leave an already bracketed paste alone even across console reads.
type consoleInput struct {
	*os.File
	idle, bracketed bool
}

const pasteStart, pasteEnd = "\x1b[200~", "\x1b[201~"

func (c *consoleInput) Read(b []byte) (int, error) {
	if len(b) <= len(pasteStart)+len(pasteEnd) {
		return c.File.Read(b)
	}
	n, err := c.File.Read(b[:len(b)-len(pasteStart)-len(pasteEnd)])
	return c.frame(b, n), err
}

func (c *consoleInput) frame(b []byte, n int) int {
	data := b[:n]
	start, end := bytes.LastIndex(data, []byte(pasteStart)), bytes.LastIndex(data, []byte(pasteEnd))
	if start >= 0 || end >= 0 {
		c.bracketed = start > end
		return n
	}
	i := bytes.IndexAny(data, "\r\n")
	if c.bracketed || i < 0 || n == 1 || (c.idle && i == n-1) {
		return n
	}
	copy(b[len(pasteStart):], data)
	copy(b, pasteStart)
	copy(b[len(pasteStart)+n:], pasteEnd)
	return n + len(pasteStart) + len(pasteEnd)
}

// Go already returns UTF-8 from ReadConsoleW. Bubble Tea v1's Windows VT
// reader applies a second locale conversion, mapping each byte to a rune
// on single-byte code pages. Undo only a complete, valid UTF-8 sequence.
func consoleText(_ tea.Model, msg tea.Msg) tea.Msg {
	key, ok := msg.(tea.KeyMsg)
	if !ok || key.Type != tea.KeyRunes || len(key.Runes) < 2 {
		return msg
	}
	b := make([]byte, len(key.Runes))
	for i, r := range key.Runes {
		if r > 255 {
			return msg
		}
		b[i] = byte(r)
	}
	if utf8.Valid(b) {
		key.Runes = []rune(string(b))
	}
	return key
}

// Stat on console handles cannot reliably distinguish a console from NUL.
func isTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

// Typeahead from the previous command must never answer an approval or
// credential prompt. The idle editor deliberately keeps typeahead.
func drainInput() {
	_ = windows.FlushConsoleInputBuffer(windows.Handle(os.Stdin.Fd()))
}
