//go:build !windows

package control

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveSocketIfUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.sock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("create socket placeholder: %v", err)
	}
	id, err := socketFileIdentity(path)
	if err != nil {
		t.Fatalf("socketFileIdentity: %v", err)
	}

	// A successor daemon replaced the socket: cleanup must leave it alone.
	successor := filepath.Join(dir, "successor")
	if err := os.WriteFile(successor, []byte("new"), 0o600); err != nil {
		t.Fatalf("create successor: %v", err)
	}
	if err := os.Rename(successor, path); err != nil {
		t.Fatalf("replace socket: %v", err)
	}
	removeSocketIfUnchanged(path, id)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("successor socket was removed: %v", err)
	}

	// The current owner may remove its own file.
	newID, err := socketFileIdentity(path)
	if err != nil {
		t.Fatalf("socketFileIdentity after replace: %v", err)
	}
	removeSocketIfUnchanged(path, newID)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected own socket to be removed, stat err = %v", err)
	}

	// A missing path is a silent no-op.
	removeSocketIfUnchanged(path, newID)
}
