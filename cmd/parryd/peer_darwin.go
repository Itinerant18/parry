package main

import (
	"syscall"
	"unsafe"
)

// Darwin SOL_LOCAL/LOCAL_PEERCRED returns struct xucred. Only the first
// two uint32 fields (version and effective UID) are needed.
func peerUID(fd uintptr) (uint32, error) {
	const solLocal, localPeercred = 0, 1
	var cred [32]uint32
	size := uint32(unsafe.Sizeof(cred))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeercred, uintptr(unsafe.Pointer(&cred[0])), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 {
		return 0, errno
	}
	if size < 8 || cred[0] != 0 {
		return 0, syscall.EINVAL
	}
	return cred[1], nil
}
