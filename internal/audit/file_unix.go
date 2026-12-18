//go:build unix

package audit

import (
	"errors"
	"os"
	"syscall"
)

// The lock spans reading the predecessor, appending the record and syncing
// a mandatory intent. Closing this descriptor releases the lock.
func lockLog(f *os.File, write bool) error {
	mode := syscall.LOCK_SH
	if write {
		mode = syscall.LOCK_EX
	}
	return syscall.Flock(int(f.Fd()), mode)
}

// Reject symbolic links at open time and never block on a substituted FIFO.
func openAuditFile(path string) (*os.File, error) {
	flags := os.O_CREATE | os.O_APPEND | os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		err = errors.New("audit log must be a private regular file")
	}
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// openAuditRead opens the log for reading without following links or
// blocking on a substituted FIFO.
func openAuditRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// openAuditModify opens the existing log for an in-place truncation.
func openAuditModify(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		err = errors.New("audit log must be a private regular file")
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// createPrivate makes a new 0600 file and never opens an existing name.
func createPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
}

func secureDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("audit directory must be a real directory")
	}

	return os.Chmod(dir, 0700)
}
