package warp

import (
	"os"

	"golang.org/x/sys/windows"
)

// Closing f releases this byte range lock, including on process exit.
func lockPruneFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
}
