package audit

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Itinerant18/parry/internal/redact"
	"github.com/Itinerant18/parry/internal/safety"
)

// Entry represents a single redacted session event persisted to ~/.parry/audit.jsonl.
type Entry struct {
	Version      int                  `json:"schema_version,omitempty"`
	Previous     string               `json:"previous_record_hash,omitempty"`
	RecordHash   string               `json:"record_hash,omitempty"`
	PolicyDigest string               `json:"policy_digest,omitempty"`
	Decision     string               `json:"decision,omitempty"`
	Timestamp    string               `json:"timestamp"`
	UserInput    string               `json:"user_input"`
	Route        string               `json:"route"`
	Command      string               `json:"command"`
	Verdict      safety.SafetyVerdict `json:"verdict"`
	Approved     bool                 `json:"approved"`
	ExitCode     int                  `json:"exit_code"`
	RollbackHint string               `json:"rollback_hint,omitempty"`
	// ApprovalID links an executed command to the single-use approval
	// that authorized it.
	ApprovalID string `json:"approval_id,omitempty"`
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
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("audit directory must be a real directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return &Logger{Path: filepath.Join(dir, "audit.jsonl")}, nil
}

func scrubList(items []string) []string {
	if items == nil {
		return nil
	}
	clean := make([]string, len(items))
	for i, value := range items {
		clean[i] = redact.Scrub(value)
	}
	return clean
}

// Log scrubs secrets and appends an audit entry.
func (l *Logger) Log(e Entry) error {
	return l.appendEntry(e, false)
}

// LogIntent must reach storage before execution. A missing logger is an
// error even if the caller normally treats observational logging as optional.
func (l *Logger) LogIntent(e Entry) error {
	return l.appendEntry(e, true)
}

func (l *Logger) appendEntry(e Entry, durable bool) error {
	if l == nil || l.Path == "" {
		if durable {
			return errors.New("audit log unavailable")
		}
		return nil
	}
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	e.UserInput = redact.Scrub(e.UserInput)
	e.Command = redact.Scrub(e.Command)
	e.RollbackHint = redact.Scrub(e.RollbackHint)
	e.Route = redact.Scrub(e.Route)
	// Reasons and binary names can include user-controlled words. Copy the
	// slices so logging never alters the caller's safety verdict.
	e.Verdict.ParsedBinaries = scrubList(e.Verdict.ParsedBinaries)
	e.Verdict.Reasons = scrubList(e.Verdict.Reasons)
	e.Verdict.DetectedHazards = scrubList(e.Verdict.DetectedHazards)

	f, err := openAuditFile(l.Path)
	if err != nil {
		return err
	}
	if err = f.Chmod(0o600); err == nil {
		err = appendLinked(f, e, durable)
	}
	if err == nil && durable {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// historyTailBytes bounds how much of the log Ctrl+R history reads.
const historyTailBytes = 64 << 10

// RecentCommands returns up to n distinct approved shell and AI commands,
// oldest first, from the tail of the log. Entries were scrubbed before they
// were written, so history search needs no separate file on disk.
func (l *Logger) RecentCommands(n int) []string {
	if l == nil || l.Path == "" || n <= 0 {
		return nil
	}
	f, err := openAuditRead(l.Path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	offset := max(info.Size()-historyTailBytes, 0)
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, historyTailBytes))
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	if offset > 0 {
		lines = lines[1:] // Drop the partial first line.
	}
	// Walk newest first so a repeated command keeps its latest position.
	seen := map[string]bool{}
	var out []string
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		var e Entry
		if json.Unmarshal([]byte(lines[i]), &e) != nil || !e.Approved || e.Command == "" || seen[e.Command] {
			continue
		}
		switch e.Route {
		case "shell", "ai", "ai_fix":
			seen[e.Command] = true
			out = append(out, e.Command)
		}
	}
	slices.Reverse(out)
	return out
}
