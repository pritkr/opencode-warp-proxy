//go:build !windows

package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const defaultControlFilename = "control.sock"

// socketFileID identifies a bound Unix socket file so cleanup can avoid
// removing a successor daemon's socket that replaced ours.
type socketFileID struct {
	dev uint64
	ino uint64
}

func socketFileIdentity(path string) (socketFileID, error) {
	info, err := os.Stat(path)
	if err != nil {
		return socketFileID{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return socketFileID{}, fmt.Errorf("stat %s: unexpected file info type %T", path, info.Sys())
	}
	return socketFileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

// removeSocketIfUnchanged removes path only while it still refers to the file
// recorded at Listen time. If the file was replaced (different device/inode)
// or cannot be stat'ed, it is left untouched.
func removeSocketIfUnchanged(path string, want socketFileID) {
	got, err := socketFileIdentity(path)
	if err != nil || got != want {
		return
	}
	_ = os.Remove(path)
}

func listenControl(addr string) (net.Listener, string, func(), error) {
	if err := os.MkdirAll(filepath.Dir(addr), 0o700); err != nil {
		return nil, "", nil, fmt.Errorf("create control dir: %w", err)
	}

	if fi, err := os.Lstat(addr); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, "", nil, fmt.Errorf("control path exists and is not a socket: %s", addr)
		}
		id, idErr := socketFileIdentity(addr)
		conn, dialErr := net.DialTimeout("unix", addr, 200*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, "", nil, fmt.Errorf("control socket already in use: %s", addr)
		}
		// Only unlink a socket when the kernel confirms no listener is bound
		// (ECONNREFUSED). Timeouts or EAGAIN indicate a busy live daemon.
		if !errors.Is(dialErr, syscall.ECONNREFUSED) && !os.IsNotExist(dialErr) {
			return nil, "", nil, fmt.Errorf("control socket busy or unreachable (%s): %w", addr, dialErr)
		}
		if idErr == nil {
			if curID, statErr := socketFileIdentity(addr); statErr == nil && curID != id {
				return nil, "", nil, fmt.Errorf("control socket already in use: %s", addr)
			}
		}
		if rmErr := os.Remove(addr); rmErr != nil && !os.IsNotExist(rmErr) {
			return nil, "", nil, fmt.Errorf("remove stale socket: %w", rmErr)
		}
	}

	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, "", nil, fmt.Errorf("listen unix %s: %w", addr, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		// Disable stdlib unconditional unlink on Close so removeSocketIfUnchanged
		// owns cleanup and can never delete a successor daemon's socket.
		ul.SetUnlinkOnClose(false)
	}
	id, err := socketFileIdentity(addr)
	if err != nil {
		_ = ln.Close()
		_ = os.Remove(addr)
		return nil, "", nil, fmt.Errorf("stat control socket: %w", err)
	}
	if err := os.Chmod(addr, 0o600); err != nil {
		_ = ln.Close()
		removeSocketIfUnchanged(addr, id)
		return nil, "", nil, fmt.Errorf("chmod control socket: %w", err)
	}

	cleanup := func() {
		removeSocketIfUnchanged(addr, id)
	}
	return ln, "", cleanup, nil
}

func newControlClient(addr string) (*http.Client, string, string, error) {
	if fi, err := os.Stat(addr); err == nil && fi.Mode().IsRegular() {
		return newControlFileClient(addr)
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", addr)
		},
	}
	return &http.Client{Timeout: clientTimeout, Transport: tr}, "http://unix", "", nil
}
