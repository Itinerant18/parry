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
	return readFile(path, false)
}

func readFile(path string, secret bool) ([]byte, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if secret {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if secret {
		if err := checkPrivate(info, false); err != nil {
			return nil, err
		}
	} else if !info.Mode().IsRegular() {
		return nil, errors.New("config must be a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("config must not be group- or world-writable (chmod 600)")
	}
	if !owned(info) {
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

func owned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

func checkPrivate(info os.FileInfo, dir bool) error {
	if !owned(info) {
		return errors.New("credentials and their directory must be owned by the current user")
	}
	if dir {
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			return errors.New("credentials directory must be a private directory (chmod 700)")
		}
	} else if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("credentials must be a private regular file (chmod 600)")
	}
	return nil
}
func checkPrivateDir(_ string, info os.FileInfo) error { return checkPrivate(info, true) }
func unsafeConfig(_ string, info os.FileInfo) bool {
	return !info.Mode().IsRegular() || !owned(info) || info.Mode().Perm()&0o022 != 0
}
func createPrivateTemp(dir string) (*os.File, error) {
	f, err := os.CreateTemp(dir, ".parry-*")
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(0600); err != nil {
		return nil, errors.Join(err, f.Close(), os.Remove(f.Name()))
	}
	return f, nil
}

// Tighten a previously created user config directory via its descriptor.
// Never chmod a symlink target or a directory controlled by another user.
func privateDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	info, err := d.Stat()
	if err != nil {
		return err
	}
	if !owned(info) || info.Mode().Perm()&0o022 != 0 {
		return errors.New("unsafe config directory, check ownership and chmod 700")
	}
	if info.Mode().Perm() != 0o700 {
		return d.Chmod(0o700)
	}
	return nil
}
