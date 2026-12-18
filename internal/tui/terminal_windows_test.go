package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestWindowsPasteFrames(t *testing.T) {
	var input consoleInput
	frame := func(text string) string {
		b := make([]byte, len(text)+len(pasteStart)+len(pasteEnd))
		n := input.frame(b, copy(b, text))
		return string(b[:n])
	}
	if frame("y\r") != pasteStart+"y\r"+pasteEnd || frame("\r") != "\r" {
		t.Fatal("approval needs a separate Enter")
	}
	input.idle = true
	const lines = "$key = \"abc\"\r\n$res = 123"
	if frame(lines) != pasteStart+lines+pasteEnd || frame("echo hello\r") != "echo hello\r" {
		t.Fatal("incorrect handling of rapid input or typed command")
	}
	for _, s := range []string{pasteStart + "echo ", lines, pasteEnd} {
		if frame(s) != s {
			t.Fatal("nested a second paste inside a bracketed paste")
		}
	}
}

func TestWindowsConsoleUnicode(t *testing.T) {
	const text = "echo café β 日本語"
	key := tea.KeyMsg{Type: tea.KeyRunes, Paste: true}
	for _, b := range []byte(text) {
		key.Runes = append(key.Runes, rune(b))
	}
	if got := feed(newPrompt(LineOptions{}), consoleText(nil, key)); got.value() != text || got.done {
		t.Fatalf("paste = %q", got.value())
	}
}
