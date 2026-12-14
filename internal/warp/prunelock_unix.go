//go:build !windows

package warp

import (
	"os"

	"golang.org/x/sys/unix"
)

// Closing f releases this advisory lock, including on process exit.
func lockPruneFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
