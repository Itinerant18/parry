// Package winprivate restricts Parry data to the Windows account that owns it.
// Check the actual handle before using it, including when a path is replaced.
package winprivate

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Elevated Windows tokens can default ownership to Administrators. Set
// the account SID and protected ACL at creation, including for temporary
// siblings, so the same strict owner check works for every launch.
func privateDescriptor(sid *windows.SID, dir bool) (*windows.SECURITY_DESCRIPTOR, error) {
	inherit := ""
	if dir {
		inherit = "OICI"
	}
	owner := sid.String()
	return windows.SecurityDescriptorFromString("O:" + owner + "D:P(A;" + inherit + ";FA;;;" + owner + ")")
}

func open(path string, dir bool, mode uint32) (*os.File, error) {
	return openAccess(path, dir, mode, 0)
}

func openAccess(path string, dir bool, mode, extra uint32) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	access := uint32(windows.GENERIC_READ) | extra
	create := mode != windows.OPEN_EXISTING
	var sa *windows.SecurityAttributes
	if create {
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return nil, err
		}
		sd, err := privateDescriptor(user.User.Sid, dir)
		if err != nil {
			return nil, err
		}
		sa = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		access |= windows.WRITE_DAC
	}
	if dir {
		if create {
			if err := windows.CreateDirectory(p, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
				return nil, &os.PathError{Op: "mkdir", Path: path, Err: err}
			}
		}
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		mode = windows.OPEN_EXISTING
	} else if mode == windows.OPEN_ALWAYS {
		access |= windows.FILE_APPEND_DATA
	} else if mode == windows.CREATE_NEW {
		access |= windows.GENERIC_WRITE
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, mode, flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	if err = check(h, dir, create); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func check(h windows.Handle, dir, restrict bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir || (!dir && info.NumberOfLinks != 1) {
		return errors.New("private storage requires a single-link regular file or real directory")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return errors.New("private storage must be owned by the current account")
	}
	if restrict {
		// Avoid rewriting the directory tree on each launch or changing the
		// log's security descriptor on every append when it is already private.
		if ownerOnly(sd, owner, dir) {
			return nil
		}
		private, err := privateDescriptor(owner, dir)
		if err != nil {
			return err
		}
		acl, _, err := private.DACL()
		if err != nil {
			return err
		}
		return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.PROTECTED_DACL_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New("missing access controls on private storage")
	}
	// Only the owner and the two privileged Windows principals may have
	// grants. Refuse unfamiliar ACE layouts instead of guessing their scope.
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unsupported private storage access rule")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(owner) && !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return errors.New("private storage grants access to another account")
		}
	}
	return nil
}

func ownerOnly(sd *windows.SECURITY_DESCRIPTOR, owner *windows.SID, dir bool) bool {
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(acl, 0, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return false
	}
	const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	if dir && ace.Header.AceFlags&inherit != inherit {
		return false
	}
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(owner)
}

func Directory(path string, create bool) error {
	mode := uint32(windows.OPEN_EXISTING)
	if create {
		mode = windows.OPEN_ALWAYS
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
	}
	f, err := open(path, true, mode)
	if err != nil {
		return err
	}
	return f.Close()
}
func Read(path string) (*os.File, error)   { return open(path, false, windows.OPEN_EXISTING) }
func Append(path string) (*os.File, error) { return open(path, false, windows.OPEN_ALWAYS) }

// Modify opens an existing private file for reading and writing, e.g. to
// truncate an incomplete trailing record.
func Modify(path string) (*os.File, error) {
	return openAccess(path, false, windows.OPEN_EXISTING, windows.GENERIC_WRITE)
}

// Create makes a new private file with exactly this name; it never opens an
// existing one.
func Create(path string) (*os.File, error) { return open(path, false, windows.CREATE_NEW) }

// Temp creates a private sibling without opening an existing name.
func Temp(dir string) (*os.File, error) {
	return open(filepath.Join(dir, ".parry-"+rand.Text()), false, windows.CREATE_NEW)
}
