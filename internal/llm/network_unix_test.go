//go:build unix

package llm

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
)

type failedRoundTrip struct{ err error }

func (f failedRoundTrip) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

func TestPreResponseRecoveryHints(t *testing.T) {
	brokenPipe := &net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE}
	for _, tc := range []struct {
		provider string
		err      error
		want     string
	}{
		{"ollama", io.EOF, "ollama serve"},
		{"ollama", brokenPipe, "ollama serve"},
		{"llamacpp", brokenPipe, "llama-server"},
		{"openai", io.EOF, "openai unreachable"},
		{"ollama", context.DeadlineExceeded, "request timed out"},
	} {
		tr := transport{
			Config: Config{Provider: tc.provider, BaseURL: "http://127.0.0.1:11434"},
			client: &http.Client{Transport: failedRoundTrip{tc.err}},
		}
		err := tr.send(context.Background(), "/test", nil, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s with %v: got %v, want %q", tc.provider, tc.err, err, tc.want)
		}
	}
}
