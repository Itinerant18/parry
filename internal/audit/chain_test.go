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
	if err := os.WriteFile(l.Path, []byte("{\"timestamp\":\"legacy\"}\n"), 0600); err != nil {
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
