package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"sync"
	"time"
	"unicode/utf8"
)

const maxFrame = 64 << 10

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

var (
	invalidRequest = &rpcError{-32600, "Invalid Request"}
	invalidParams  = &rpcError{-32602, "Invalid params"}
	denied         = &rpcError{-32001, "Execution denied. Review the command and approve it again."}
)

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func failure(id json.RawMessage, e *rpcError) *response {
	return &response{JSONRPC: "2.0", ID: id, Error: e}
}

// stdout and stderr are copied concurrently by os/exec. Serialize whole
// frames, and cancel the request on backpressure instead of queuing output.
type wire struct {
	conn   net.Conn
	mu     sync.Mutex
	cancel context.CancelFunc
}

func (w *wire) send(v any) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	err := w.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err == nil {
		err = json.NewEncoder(w.conn).Encode(v)
	}
	if err != nil {
		w.cancel()
	}
	return err
}

func (s *server) handle(parent context.Context, conn net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	w := &wire{conn: conn, cancel: cancel}
	session := &session{server: s, cwd: s.cwd, mode: "ro"}
	// A separate reader observes disconnect even during a silent, long job.
	// Per-connection dispatch stays serial, with bounded pipelining.
	frames := make(chan []byte, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		r := bufio.NewReaderSize(conn, maxFrame)
		for {
			line, err := r.ReadSlice('\n')
			if err != nil {
				return
			}
			select {
			case frames <- bytes.Clone(line):
			default:
				return
			}
		}
	}()
	defer func() { stop(); cancel(); _ = conn.Close(); <-done }()
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-frames:
			if ctx.Err() != nil {
				return
			}
			reply := session.frame(ctx, w, bytes.TrimSpace(line))
			if reply != nil && w.send(reply) != nil {
				return
			}
		}
	}
}

// object accepts exactly one object, rejecting duplicate keys. All supported
// method parameters are scalars or arrays of strings, never nested objects.
type object map[string]json.RawMessage

func parseObject(data []byte) (object, bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	obj := object{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || obj[name] != nil {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		obj[name] = value
	}
	return obj, true // frame already passed json.Valid
}
func (o object) str(k string) string {
	var v string
	if json.Unmarshal(o[k], &v) != nil {
		return ""
	}
	return v
}

func (s *session) frame(ctx context.Context, w *wire, line []byte) any {
	if !utf8.Valid(line) || !json.Valid(line) {
		return failure(nil, &rpcError{-32700, "Parse error"})
	}
	if line[0] != '[' {
		if r := s.request(ctx, w, line); r != nil {
			return r
		}
		return nil
	}
	var batch []json.RawMessage
	if json.Unmarshal(line, &batch) != nil || len(batch) == 0 || len(batch) > 16 {
		return failure(nil, invalidRequest)
	}
	var results []*response
	for _, item := range batch {
		if ctx.Err() != nil {
			return nil
		}
		if r := s.request(ctx, w, item); r != nil {
			results = append(results, r)
		}
	}
	if len(results) == 0 {
		return nil
	}
	return results
}

func (s *session) request(ctx context.Context, w *wire, data []byte) *response {
	req, ok := parseObject(data)
	if !ok || req.str("jsonrpc") != "2.0" || req.str("method") == "" {
		return failure(nil, invalidRequest)
	}
	id := req["id"]
	// No fire-and-forget operations. In particular, a notification must
	// never switch a session to RW or spend a pending execution approval.
	if id == nil {
		return nil
	}
	if !bytes.Equal(id, []byte("null")) && id[0] != '"' && id[0] != '-' && (id[0] < '0' || id[0] > '9') {
		return failure(nil, invalidRequest)
	}
	params := object{}
	if raw, exists := req["params"]; exists {
		if params, ok = parseObject(raw); !ok {
			return failure(id, invalidParams)
		}
	}
	result, e := s.call(ctx, w, id, req.str("method"), params)
	if e != nil {
		return failure(id, e)
	}
	return &response{JSONRPC: "2.0", ID: id, Result: result}
}
