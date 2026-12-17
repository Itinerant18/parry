//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/Itinerant18/parry/internal/redact"
)

// Keep incomplete lines across pipe reads: scrubbing individual Write calls
// would leak split credentials. Suppress oversized lines and multiline keys.
type stream struct {
	wire                  *wire
	id                    json.RawMessage
	method                string
	partial               []byte
	oversized, privateKey bool
}

func (s *stream) Write(p []byte) (int, error) {
	n := len(p)
	var out strings.Builder
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		end := len(p)
		if i >= 0 {
			end = i + 1
		}
		if !s.oversized {
			take := min(end, 16*1024-len(s.partial))
			s.partial = append(s.partial, p[:take]...)
			s.oversized = take != end
		}
		p = p[end:]
		if i >= 0 {
			out.WriteString(s.line())
		}
	}
	return n, s.send(out.String())
}

func (s *stream) line() string {
	text := string(s.partial)
	overflow := s.oversized
	s.oversized = false
	s.partial = s.partial[:0]
	if strings.Contains(text, "-----BEGIN ") && strings.Contains(text, "PRIVATE KEY-----") {
		s.privateKey = true
	}
	if s.privateKey {
		if strings.Contains(text, "-----END ") && strings.Contains(text, "PRIVATE KEY-----") {
			s.privateKey = false
		}
		return "[REDACTED]\n"
	}
	if overflow {
		return "[oversized line omitted]\n"
	}
	return redact.Scrub(text)
}

func (s *stream) send(data string) error {
	if data == "" {
		return nil
	}
	return s.wire.send(map[string]any{"jsonrpc": "2.0", "method": s.method, "params": map[string]any{"id": s.id, "data": data}})
}

func (s *stream) flush() error { return s.send(s.line()) }
