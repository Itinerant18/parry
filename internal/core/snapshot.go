package core

import (
	"crypto/sha256"
	"os"
	"slices"

	"github.com/Itinerant18/parry/internal/shell"
)

// Files can be replaced while the user reviews a command. Compare identities
// without opening targets for data, executing anything or invoking a shell.
// This catches stale reviews. A shell can still resolve dynamic names, aliases,
// or another resource after the last check. It is not a filesystem sandbox.
type launchSnapshot struct {
	dir       os.FileInfo
	uid       string
	shellPath string
	env       [32]byte
	files     []reviewFile
	patterns  map[string][]string
	valid     bool
	impact    Impact
}

type reviewFile struct {
	name               string
	path               string
	info, link, parent os.FileInfo
	executable         bool
}

func executionEnv() [32]byte {
	// In-memory only. NUL cannot occur in an environment entry.
	h := sha256.New()
	for _, entry := range os.Environ() {
		h.Write([]byte(entry))
		h.Write([]byte{0})
	}
	return [32]byte(h.Sum(nil))
}

func snapshotLaunch(cwd, cmd string, reviewFiles, estimate bool) launchSnapshot {
	dir, err := os.Stat(cwd)
	if err != nil || !dir.IsDir() {
		return launchSnapshot{}
	}
	s := launchSnapshot{dir: dir, uid: accountID(), env: executionEnv(), valid: true}
	if s.uid == "" || !pinIdentity(dir) {
		return launchSnapshot{}
	}
	if !reviewFiles {
		return s
	}
	seen := map[string]bool{}
	add := func(name string, executable bool) {
		if name == "" || !s.valid {
			return
		}
		key := name
		if executable {
			key = "\x00" + name
		}
		if seen[key] {
			return
		}
		seen[key] = true
		if len(seen) > 128 {
			s.valid = false
			return
		}
		file, ok := resolveReviewFile(cwd, name, executable)
		s.valid = ok
		s.files = append(s.files, file)
	}
	path := shell.Path()
	if path == "" {
		return launchSnapshot{}
	}
	s.shellPath = path
	add(path, true)
	s.review(cwd, cmd, estimate, add)
	return s
}

func (s launchSnapshot) matches(cwd string) bool {
	if s.shellPath != "" && shell.Path() != s.shellPath {
		return false
	}
	if !s.valid || s.uid != accountID() || s.env != executionEnv() {
		return false
	}
	dir, err := os.Stat(cwd)
	if err != nil || !os.SameFile(s.dir, dir) {
		return false
	}
	for pattern, names := range s.patterns {
		now, ok := globNames(cwd, pattern)
		if !ok || !slices.Equal(names, now) {
			return false
		}
	}
	for _, f := range s.files {
		current, ok := resolveReviewFile(cwd, f.name, f.executable)
		if !ok || f.path != current.path || !sameResource(f.info, current.info) ||
			!sameResource(f.link, current.link) || !sameResource(f.parent, current.parent) {
			return false
		}
	}
	return true
}

func sameResource(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	return a.IsDir() || (a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()))
}
