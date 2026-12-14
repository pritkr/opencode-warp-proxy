package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	renameAttempts = 5
	renameBackoff  = 80 * time.Millisecond
)

// WriteFile writes data to a temporary file in the destination directory,
// sets mode, syncs to disk, closes, and atomically renames over path.
// On Windows, transient rename errors (e.g. AV/reader locks) are retried.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	dirMode := os.FileMode(0o755)
	if mode != 0 && mode&0o077 == 0 {
		dirMode = 0o700
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if mode != 0 {
		if err := f.Chmod(mode); err != nil {
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := RenameWithRetry(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	if runtime.GOOS != "windows" {
		if df, err := os.Open(dir); err == nil {
			_ = df.Sync()
			_ = df.Close()
		}
	}
	return nil
}

// RenameWithRetry renames oldPath to newPath, retrying briefly on Windows
// where concurrent readers or AV scanners can hold transient file locks.
func RenameWithRetry(oldPath, newPath string) error {
	attempts := 1
	if runtime.GOOS == "windows" {
		attempts = renameAttempts
	}
	var err error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			time.Sleep(renameBackoff * time.Duration(1<<(attempt-1)))
		}
		if err = os.Rename(oldPath, newPath); err == nil {
			return nil
		}
	}
	return err
}
