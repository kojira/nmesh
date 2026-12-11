//go:build windows

package core

import (
	"os"

	"golang.org/x/sys/windows"
)

// Windows 版は試験的（userspace/SOCKS のみ）。flock の代わりに LockFileEx で排他する。
func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, new(windows.Overlapped))
}

func unlockFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
}
