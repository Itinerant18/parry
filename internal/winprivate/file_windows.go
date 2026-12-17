// Package winprivate restricts Parry data to the Windows account that owns it.
// Check the actual handle before using it, including when a path is replaced.
package winprivate

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func open(path string, dir, create bool) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	access, mode := uint32(windows.GENERIC_READ), uint32(windows.OPEN_EXISTING)
	if dir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	if create {
		access |= windows.WRITE_DAC
		if !dir {
			access |= windows.FILE_APPEND_DATA
			mode = windows.OPEN_ALWAYS
		}
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, mode, flags, 0)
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
		return errors.New("private storage requires an single-link regular file or real directory")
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
		inherit := ""
		if dir {
			inherit = "OICI"
		}
		private, err := windows.SecurityDescriptorFromString("D:P(A;" + inherit + ";FA;;;" + owner.String() + ")")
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
	if create {
		if err := os.MkdirAll(path, 0700); err != nil {
			return err
		}
	}
	f, err := open(path, true, create)
	if err != nil {
		return err
	}
	return f.Close()
}
func Read(path string) (*os.File, error)   { return open(path, false, false) }
func Append(path string) (*os.File, error) { return open(path, false, true) }

// Temp files inherit the private directory ACL. Verify before writing data.
func CheckTemp(f *os.File) error { return check(windows.Handle(f.Fd()), false, false) }
