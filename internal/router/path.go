package router

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// pathIndex holds every file name in the $PATH directories. On WSL the
// Windows entries make exec.LookPath cost 140-280 ms per miss, so the index
// is built once, off the input path, and turns lookups into map hits.
//
// ponytail: names only, no exec-bit check (a stat per entry is 15k 9p round
// trips on WSL). A non-executable name just routes to the shell, which
// reports it. A tool installed mid-session is missed until restart; the
// single-word rule, flags and the ! prefix still reach the shell.
type pathIndex struct {
	path  string
	done  chan struct{}
	names map[string]struct{}
	list  []string // sorted, for completion
}

var (
	idxMu sync.Mutex
	idx   *pathIndex

	firstReady     = make(chan struct{})
	firstReadyOnce sync.Once
)

// Ready closes once the first $PATH index is built. It never starts a scan.
func Ready() <-chan struct{} { return firstReady }

// Warm starts indexing $PATH in the background. Call it once the REPL is
// starting; it does not delay startup.
func Warm() { current() }

func current() *pathIndex {
	path := os.Getenv("PATH")
	idxMu.Lock()
	defer idxMu.Unlock()
	if idx == nil || idx.path != path {
		idx = &pathIndex{path: path, done: make(chan struct{})}
		go idx.build()
	}
	return idx
}

func (p *pathIndex) build() {
	names := map[string]struct{}{}
	for _, dir := range filepath.SplitList(p.path) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() {
				name := e.Name()
				if runtime.GOOS == "windows" {
					name = strings.ToLower(name)
					switch ext := filepath.Ext(name); ext {
					case ".exe", ".cmd", ".bat", ".com":
						names[strings.TrimSuffix(name, ext)] = struct{}{}
					}
				}
				names[name] = struct{}{}
			}
		}
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	p.names, p.list = names, list
	close(p.done)
	firstReadyOnce.Do(func() { close(firstReady) })
}

// onPath reports whether name is a command on $PATH. Without wait it never
// blocks: an unready index answers false.
func onPath(name string, wait bool) bool {
	if runtime.GOOS == "windows" {
		name = strings.ToLower(name)
	}
	p := current()
	select {
	case <-p.done:
		_, ok := p.names[name]
		return ok
	default:
	}
	if !wait {
		return false
	}
	_, err := exec.LookPath(name)
	return err == nil
}

// Executables returns $PATH commands and shell words starting with prefix,
// sorted. It waits for the index (one scan per session).
func Executables(prefix string) []string {
	if runtime.GOOS == "windows" {
		prefix = strings.ToLower(prefix)
	}
	p := current()
	<-p.done
	i := sort.SearchStrings(p.list, prefix)
	var out []string
	for ; i < len(p.list) && strings.HasPrefix(p.list[i], prefix); i++ {
		out = append(out, p.list[i])
	}
	for w := range shellWords {
		if strings.HasPrefix(w, prefix) && w[0] >= 'a' && w[0] <= 'z' {
			if _, dup := p.names[w]; !dup {
				out = append(out, w)
			}
		}
	}
	sort.Strings(out)
	return out
}
