package audit

import (
	"os"

	"github.com/Itinerant18/parry/internal/winprivate"
	"golang.org/x/sys/windows"
)

func secureDirectory(path string) error             { return winprivate.Directory(path, true) }
func openAuditFile(path string) (*os.File, error)   { return winprivate.Append(path) }
func openAuditRead(path string) (*os.File, error)   { return winprivate.Read(path) }
func openAuditModify(path string) (*os.File, error) { return winprivate.Modify(path) }
func createPrivate(path string) (*os.File, error)   { return winprivate.Create(path) }

// Closing the file releases the range lock after append and optional sync.
func lockLog(f *os.File, write bool) error {
	var flags uint32
	if write {
		flags = windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	return windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, ^uint32(0), ^uint32(0), &windows.Overlapped{})
}
