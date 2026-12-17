// Package tui renders parry's terminal surfaces and collects raw keyboard
// selections. It never decides policy: verdicts come from internal/safety and
// quoting or command assembly stays with the caller.
package tui

import (
	"os"
	"strings"
	"unicode"

	"github.com/Itinerant18/parry/internal/safety"
	"github.com/charmbracelet/lipgloss"
)

// KNOWN COST: bubbletea v1's own init() calls lipgloss.HasDarkBackground,
// which sends an OSC 11 + DSR query on a TTY before any parry code runs.
// Real terminals answer DSR at once (one round trip; skipped entirely under
// TERM=screen*/tmux*/dumb). A terminal answering neither would wait up to
// termenv.OSCTimeout (5 s). Bubble Tea v2 drops this; revisit on upgrade.

// Semantic tokens from docs/DESIGN.md §2. Lip Gloss degrades hex to ANSI-16
// and drops color entirely under NO_COLOR or TERM=dumb.
var (
	accent      = lipgloss.AdaptiveColor{Dark: "#38BDF8", Light: "#0284C7"}
	riskRO      = lipgloss.AdaptiveColor{Dark: "#4ADE80", Light: "#15803D"}
	riskMut     = lipgloss.AdaptiveColor{Dark: "#FBBF24", Light: "#B45309"}
	riskDestr   = lipgloss.AdaptiveColor{Dark: "#F87171", Light: "#B91C1C"}
	modeRO      = lipgloss.AdaptiveColor{Dark: "#60A5FA", Light: "#1D4ED8"}
	muted       = lipgloss.AdaptiveColor{Dark: "#94A3B8", Light: "#64748B"}
	bold        = lipgloss.NewStyle().Bold(true)
	dim         = lipgloss.NewStyle().Foreground(muted)
	accentStyle = lipgloss.NewStyle().Foreground(accent)
)

// MaxWidth caps card text per DESIGN §3.
const MaxWidth = 100

func Bold(s string) string   { return bold.Render(s) }
func Dim(s string) string    { return dim.Render(s) }
func Accent(s string) string { return accentStyle.Render(s) }
func Warn(s string) string   { return lipgloss.NewStyle().Foreground(riskMut).Render(s) }
func Alert(s string) string  { return lipgloss.NewStyle().Foreground(riskDestr).Bold(true).Render(s) }
func OK(s string) string     { return lipgloss.NewStyle().Foreground(riskRO).Render(s) }

func tierColor(t safety.RiskTier) lipgloss.TerminalColor {
	switch t {
	case safety.RiskReadOnly:
		return riskRO
	case safety.RiskMutating:
		return riskMut
	}
	return riskDestr
}

// Badge pairs the tier color with an explicit text label (never color-only).
func Badge(t safety.RiskTier) string {
	return lipgloss.NewStyle().Foreground(tierColor(t)).Bold(true).Render("[" + string(t) + "]")
}

// Pill renders the compact prompt mode tag (RW, RO, RO·AUTO, PLAN) as
// bold colored text. The label itself carries the mode, never color alone.
func Pill(mode string) string {
	c := lipgloss.TerminalColor(riskRO)
	switch {
	case strings.HasPrefix(mode, "RO"):
		c = modeRO
	case mode == "PLAN":
		c = riskMut
	}
	if _, off := os.LookupEnv("NO_COLOR"); off || os.Getenv("TERM") == "dumb" {
		return "[" + mode + "]" // DESIGN §2 no-color form
	}
	return lipgloss.NewStyle().Foreground(c).Bold(true).Render(mode)
}

// RouteTag is the live two-character route pill shown while typing: sh
// (muted), ai (accent), ?? (blue explain), : (builtin). Empty input shows
// two spaces so the prompt does not shift.
func RouteTag(kind string, empty bool) string {
	if empty {
		return "  "
	}
	switch kind {
	case "ai":
		return accentStyle.Bold(true).Render("ai")
	case "explain":
		return lipgloss.NewStyle().Foreground(modeRO).Render("??")
	case "builtin":
		return dim.Render(": ")
	}
	return dim.Render("sh")
}

// Hint renders a key-hint footer line for a card.
func Hint(s string) string { return dim.Render(s) }

// Card prefixes every line with a left accent bar tinted by the risk tier.
// No right border, so a mouse selection copies commands cleanly.
func Card(t safety.RiskTier, lines ...string) string {
	bar := lipgloss.NewStyle().Foreground(tierColor(t)).Render("│")
	var b strings.Builder
	for _, l := range lines {
		for part := range strings.SplitSeq(l, "\n") {
			b.WriteString(bar)
			if part != "" {
				b.WriteByte(' ')
				b.WriteString(part)
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// Wrap soft-wraps prose (never commands) to the card width.
func Wrap(s string) string {
	return lipgloss.NewStyle().Width(MaxWidth - 2).Render(s)
}

// Sanitize strips control and format characters (ANSI introducers, bidi
// overrides, newlines) from untrusted text before it reaches the terminal.
func Sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// Interactive reports whether both stdin and stdout are terminals and the
// terminal can take raw-mode programs. ModeCharDevice keeps us on stdlib.
func Interactive() bool {
	return isTerminal(os.Stdin) && isTerminal(os.Stdout) && os.Getenv("TERM") != "dumb"
}

// InputTerminal also detects a terminal where Interactive is false, e.g.
// redirected output. Never use an echoing scanner for a secret there.
func InputTerminal() bool { return isTerminal(os.Stdin) }

// Animated additionally requires color, matching DESIGN §7.
func Animated() bool {
	_, noColor := os.LookupEnv("NO_COLOR")
	return Interactive() && !noColor
}

// ponytail: char device minus /dev/null, which is a char device too and is
// the usual way to run non-interactively. Other non-tty char devices
// (/dev/zero) would still pass; a TCGETS ioctl per OS fixes that if needed.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(st, null)
}

// DrainInput discards unread terminal input (see drainInput).
func DrainInput() { drainInput() }
