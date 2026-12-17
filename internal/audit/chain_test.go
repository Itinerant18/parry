package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestVerifyAuditCheckpoint(t *testing.T) {
	l := &Logger{Path: filepath.Join(t.TempDir(), "audit.jsonl")}
	f, err := openAuditFile(l.Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("{\"timestamp\":\"legacy\"}\n"); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.LogIntent(Entry{Command: "pwd"}); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(l.Path)
	if err != nil {
		t.Fatal(err)
	}
	n, legacy, saved, err := l.Verify("")
	if n != 1 || legacy != 1 || err != nil || saved == "" {
		t.Fatalf("initial verify %d %d %v", n, legacy, err)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if err := l.LogIntent(Entry{Command: "ls"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	n, _, head, err := l.Verify(saved)
	if err != nil || n != 13 {
		t.Fatalf("concurrent writes: %d %v", n, err)
	}
	if err := os.WriteFile(l.Path, first, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := l.Verify(head); err == nil {
		t.Fatal("lost checkpoint went undetected")
	}
	for _, bad := range [][]byte{bytes.Replace(first, []byte("pwd"), []byte("bad"), 1), first[:len(first)-1]} {
		if err := os.WriteFile(l.Path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := l.Verify(""); err == nil {
			t.Fatal("broken record passed verification")
		}
		if err := l.LogIntent(Entry{Command: "ls"}); err == nil {
			t.Fatal("accepted invalid predecessor")
		}
	}
}

func TestAuditHistoryMutation(t *testing.T) {
	l := &Logger{Path: filepath.Join(t.TempDir(), "audit.jsonl")}
	for _, cmd := range []string{"pwd", "ls", "id", "date"} {
		if err := l.LogIntent(Entry{Command: cmd}); err != nil {
			t.Fatal(err)
		}
	}
	n, _, checkpoint, err := l.Verify("")
	if err != nil || n != 4 {
		t.Fatal(n, err)
	}
	data, err := os.ReadFile(l.Path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	join := func(ids ...int) []byte {
		var b []byte
		for _, i := range ids {
			b = append(b, lines[i]...)
		}
		return b
	}
	for name, changed := range map[string][]byte{
		"edit":   bytes.Replace(data, []byte("\"ls\""), []byte("\"wc\""), 1),
		"delete": join(0, 2, 3), "delete head": join(1, 2, 3),
		"reorder": join(0, 2, 1, 3), "duplicate": join(0, 1, 1, 2, 3),
		"partial": data[:len(data)-5], "all": nil, "truncate": join(0, 1, 2),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(l.Path, changed, 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := l.Verify(checkpoint); err == nil {
				t.Fatal("accepted corrupted log with trusted checkpoint")
			}
			// A whole-record truncation is a valid prefix in isolation.
			_, _, _, err := l.Verify("")
			if (err == nil) != (name == "truncate") {
				t.Fatalf("unexpected unanchored result: %v", err)
			}
		})
	}
}
