package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

const (
	appDirName      = "opencode-warp"
	openCodeDirName = "opencode"
	serviceJSONName = "service.json"
	controlJSONName = "control.json"
)

// AppDir returns the per-user application directory for opencode-warp
// (used for warp.json, daemon PID/lock state, and the Unix control socket).
func AppDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, appDirName), nil
}

// OpenCodeConfigDir returns OpenCode's configuration directory.
// It honors XDG_CONFIG_HOME when set, otherwise uses ~/.config/opencode on Unix
// and %USERPROFILE%\.config\opencode on Windows, falling back to os.UserConfigDir.
func OpenCodeConfigDir() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, openCodeDirName), nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", openCodeDirName), nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, openCodeDirName), nil
}

// ServiceJSONPath returns the path to OpenCode's service.json file.
func ServiceJSONPath() (string, error) {
	dir, err := OpenCodeConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, serviceJSONName), nil
}

// ControlAddr returns the IPC endpoint for CLI-to-daemon communication:
// OPENCODE_WARP_CONTROL if set, otherwise <AppDir>/control.json on Windows and
// /tmp/opencode-warp-<uid>.sock on Unix (kept short to stay well under
// macOS's 104-byte sun_path limit).
func ControlAddr() string {
	if env := os.Getenv("OPENCODE_WARP_CONTROL"); env != "" {
		return env
	}
	if runtime.GOOS == "windows" {
		dir, err := AppDir()
		if err != nil {
			return filepath.Join(os.TempDir(), appDirName+"-"+controlJSONName)
		}
		return filepath.Join(dir, controlJSONName)
	}
	return filepath.Join("/tmp", fmt.Sprintf("%s-%d.sock", appDirName, os.Getuid()))
}
