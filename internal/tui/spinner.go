package tui

import (
	"context"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
)

type spinDone struct{ err error }

type spinModel struct {
	label  string
	spin   spinner.Model
	run    tea.Cmd
	cancel context.CancelFunc
	err    error
	done   bool
}

func (m spinModel) Init() tea.Cmd { return tea.Batch(m.spin.Tick, m.run) }

func (m spinModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case spinDone:
		m.done, m.err = true, msg.err
		return m, tea.Quit
	case tea.KeyMsg:
		// Raw mode turns Ctrl+C into a key. Cancel the in-flight request
		// context directly; fn returns on its own and its result is dropped.
		if msg.String() == "ctrl+c" {
			m.cancel()
			m.done, m.err = true, context.Canceled
			return m, tea.Quit
		}
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m spinModel) View() string {
	if m.done {
		return "" // Erase the spinner line.
	}
	return m.spin.View() + " " + Dim(m.label)
}

// Spin runs fn with a spinner. Ctrl+C cancels fn's context and returns
// context.Canceled. Spin always waits for fn to return, so fn never writes
// to caller state after Spin returns.
func Spin(label string, fn func(context.Context) error) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var fnErr error
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		fnErr = fn(ctx)
	}()
	m := spinModel{
		label:  label,
		spin:   spinner.New(spinner.WithSpinner(spinner.Dot), spinner.WithStyle(accentStyle)),
		run:    func() tea.Msg { <-finished; return spinDone{fnErr} },
		cancel: cancel,
	}
	res, err := tea.NewProgram(m).Run()
	cancel()
	<-finished
	if err != nil {
		return err
	}
	return res.(spinModel).err
}
