package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/user/parry/internal/redact"
	"github.com/user/parry/internal/safety"
)

// Entry represents a single redacted session event persisted to ~/.parry/audit.jsonl.
type Entry struct {
	Timestamp    string               `json:"timestamp"`
	UserInput    string               `json:"user_input"`
	Route        string               `json:"route"`
	Command      string               `json:"command"`
	Verdict      safety.SafetyVerdict `json:"verdict"`
	Approved     bool                 `json:"approved"`
	ExitCode     int                  `json:"exit_code"`
	RollbackHint string               `json:"rollback_hint,omitempty"`
}

// Logger appends JSONL records to disk.
type Logger struct {
	Path string
}

// NewDefaultLogger creates an audit logger at ~/.parry/audit.jsonl.
func NewDefaultLogger() (*Logger, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(home, ".parry")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Logger{Path: filepath.Join(dir, "audit.jsonl")}, nil
}

// Log scrubs secrets and appends an audit entry.
func (l *Logger) Log(e Entry) error {
	if l == nil || l.Path == "" {
		return nil
	}
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	e.UserInput = redact.Scrub(e.UserInput)
	e.Command = redact.Scrub(e.Command)
	e.RollbackHint = redact.Scrub(e.RollbackHint)

	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}
