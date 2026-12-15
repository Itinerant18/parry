//go:build unix

package config

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// readUserFile refuses a config file that another user could have written:
// it chooses the LLM endpoint, so it must be owned by the current user and
// not group- or world-writable.
func readUserFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("config must be a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("config must not be group- or world-writable (chmod 600)")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return nil, errors.New("config must be owned by the current user")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, errors.New("file too large")
	}
	return data, nil
}
