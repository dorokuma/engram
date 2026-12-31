//go:build windows

package store

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	winLockfileExclusiveLock     = 0x00000002
	winFileFlagOpenReparsePoint  = 0x00200000
	winFileAttributeReparsePoint = 0x00000400
	winFileAttributeDirectory    = 0x00000010
	winFileTypeDisk              = 0x0001
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
	procGetFileType  = kernel32.NewProc("GetFileType")
)

func acquireInitLock(lockPath string) (func(), error) {
	pathPtr, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	handle, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL|winFileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		_ = syscall.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&winFileAttributeReparsePoint != 0 {
		_ = syscall.CloseHandle(handle)
		return nil, errors.New("engram init lock must not be a symlink or reparse point")
	}
	if info.FileAttributes&winFileAttributeDirectory != 0 {
		_ = syscall.CloseHandle(handle)
		return nil, errors.New("engram init lock must be a regular file")
	}
	if ft, _, _ := procGetFileType.Call(uintptr(handle)); ft != winFileTypeDisk {
		_ = syscall.CloseHandle(handle)
		return nil, errors.New("engram init lock must be a regular file")
	}
	var ov syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		uintptr(handle),
		winLockfileExclusiveLock,
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if r1 == 0 {
		_ = syscall.CloseHandle(handle)
		return nil, fmt.Errorf("lock init file: %w", callErr)
	}
	return func() {
		var uov syscall.Overlapped
		_, _, _ = procUnlockFileEx.Call(
			uintptr(handle),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&uov)),
		)
		_ = syscall.CloseHandle(handle)
	}, nil
}
