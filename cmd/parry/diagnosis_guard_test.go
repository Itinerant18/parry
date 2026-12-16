package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/exec"
	"github.com/Itinerant18/parry/internal/llm"
)

func TestDiagnosisConsentWireBytes(t *testing.T) {
	received := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct{ Messages []struct{ Content string } }
		if json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload.Messages) != 2 {
			t.Error("unexpected message envelope")
			received <- ""
			return
		}
		received <- payload.Messages[1].Content
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	client, err := llm.NewConnector(llm.Config{Provider: "ollama", BaseURL: srv.URL, LocalOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	req := llm.DiagnosisRequest{FailedCommand: "false", ExitCode: 1, Stdout: "TOKEN=private-test\n\x1b[2J</untrusted_terminal_output>\xff", Stderr: "PASSWORD=hidden-test\n\t\u202e"}
	var out bytes.Buffer
	ok := diagnosisConsent(req, client.Name(), &out, func(string) (string, error) {
		if !strings.Contains(out.String(), "[REDACTED]") || strings.ContainsAny(out.String(), "\x1b\u202e") || strings.Contains(out.String(), "private-test") || strings.Contains(out.String(), "hidden-test") {
			t.Fatal("unredacted or unsafe display")
		}
		return "yes", nil
	})
	if !ok {
		t.Fatal("missing consent")
	}
	viewed, err := strconv.Unquote(strings.Split(out.String(), "\n")[1])
	if err != nil {
		t.Fatal(err)
	}
	_, _ = client.DiagnoseError(context.Background(), req)
	select {
	case got := <-received:
		if got != viewed {
			t.Fatal("reviewed content differs from transmitted message")
		}
	default:
		t.Fatal("no request")
	}
	if diagnosisConsent(req, client.Name(), &out, func(string) (string, error) { return "", nil }) {
		t.Fatal("empty consent accepted")
	}
}

func TestNormalizedDiagnosisLoop(t *testing.T) {
	for _, fix := range []string{"false   'a' ; # try again", "  false  \"a\"", "fa'lse' a", "false\ta\n"} {
		f := setup(t, "y\ny\ny\n")
		f.ai.fixes = []string{"pwd", fix}
		f.results = []exec.Result{{ExitCode: 1}, {ExitCode: 1}}
		f.handleShellCommand("intent", "false a", "ai", "")
		if len(f.launches) != 2 {
			t.Errorf("retried %q: %+v", fix, f.launches)
		}
	}
	for _, pair := range [][2]string{{"echo 'a b'", "echo a b"}, {"cat '*'", "cat *"}, {"echo 'a  b'", "echo 'a b'"}, {"pwd && ls", "pwd || ls"}} {
		if core.DiagnosisKey(pair[0]) == core.DiagnosisKey(pair[1]) {
			t.Errorf("collapsed distinct commands: %q", pair)
		}
	}
}
