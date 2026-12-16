package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxRecordBytes = 2 << 20

func checksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Read only the final complete line, growing the window for large entries.
func tail(f *os.File) ([]byte, error) {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return nil, err
	}
	size := info.Size()
	for window := int64(4096); window <= maxRecordBytes*2; window *= 2 {
		n := min(window, size)
		data := make([]byte, n)
		if _, err := f.ReadAt(data, size-n); err != nil {
			return nil, err
		}
		if data[n-1] != '\n' {
			return nil, errors.New("incomplete audit record")
		}
		data = data[:n-1]
		start := bytes.LastIndexByte(data, '\n') + 1
		if start != 0 || n == size {
			if len(data) == start || len(data)-start >= maxRecordBytes {
				break
			}
			return data[start:], nil
		}
	}
	return nil, errors.New("invalid audit record length")
}

// Hash only scrubbed fields. Version 1 uses the stable field order in Entry.
// Each link also commits to the exact bytes of the preceding JSON object.
func appendLinked(f *os.File, e Entry, durable bool) error {
	if err := lockLog(f, true); err != nil {
		return err
	}
	previous, err := tail(f)
	if err != nil {
		return err
	}
	if durable && previous != nil {
		var prev Entry
		if json.Unmarshal(previous, &prev) != nil || prev.Timestamp == "" ||
			(prev.Version == 0 && (prev.RecordHash != "" || prev.Previous != "")) ||
			(prev.Version != 0 && !validRecord(prev, previous)) {
			return errors.New("invalid previous audit record")
		}
	}
	e.Version, e.Previous, e.RecordHash = 1, checksum(previous), ""
	content, err := json.Marshal(e)
	if err != nil {
		return err
	}
	e.RecordHash = checksum(content)
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(line) >= maxRecordBytes {
		return errors.New("audit record too large")
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

func validRecord(e Entry, raw []byte) bool {
	if e.Version != 1 {
		return false
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(canonical, raw) {
		return false
	}
	hash := e.RecordHash
	e.RecordHash = ""
	content, err := json.Marshal(e)
	return err == nil && hash == checksum(content)
}

// Verify checks the linked suffix and optionally requires a previously saved
// head to occur in the chain. Legacy records have no integrity guarantees.
// A local writer can rewrite an unanchored chain, including its final line.
func (l *Logger) Verify(checkpoint string) (count, legacy int, head string, err error) {
	f, err := openAuditRead(l.Path)
	if err != nil {
		return 0, 0, "", err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return 0, 0, "", errors.New("audit log is not a regular file")
	}
	if err = lockLog(f, false); err != nil {
		return 0, 0, "", err
	}
	r := bufio.NewReaderSize(f, maxRecordBytes)
	previous := checksum(nil)
	anchored := checkpoint == ""
	for {
		line, readErr := r.ReadSlice('\n')
		if readErr == io.EOF && len(line) == 0 {
			break
		}
		var e Entry
		if readErr != nil || json.Unmarshal(line, &e) != nil || e.Timestamp == "" {
			return 0, 0, "", fmt.Errorf("invalid audit line %d", count+legacy+1)
		}
		raw := line[:len(line)-1]
		if e.Version == 0 && count == 0 && e.RecordHash == "" && e.Previous == "" {
			legacy++
		} else {
			if e.Previous != previous || !validRecord(e, raw) {
				return 0, 0, "", fmt.Errorf("broken audit chain at line %d", count+legacy+1)
			}
			count++
			head = checksum(raw)
			if head == checkpoint {
				anchored = true
			}
		}
		previous = checksum(raw)
	}
	if !anchored {
		return 0, 0, "", errors.New("saved checkpoint missing from audit chain")
	}
	if count == 0 {
		return 0, legacy, "", errors.New("no linked audit records")
	}
	return count, legacy, head, nil
}
