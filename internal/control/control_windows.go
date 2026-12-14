//go:build windows

package control

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/pritkr/opencode-warp-proxy/internal/atomicfile"
)

const defaultControlFilename = "control.json"

func listenControl(addr string) (net.Listener, string, func(), error) {
	if err := os.MkdirAll(filepath.Dir(addr), 0o700); err != nil {
		return nil, "", nil, fmt.Errorf("create control dir: %w", err)
	}
	if _, err := GetStatus(addr); err == nil {
		return nil, "", nil, fmt.Errorf("control server already running at %s", addr)
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, "", nil, fmt.Errorf("generate control token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", nil, fmt.Errorf("listen loopback: %w", err)
	}

	payload, err := json.Marshal(controlInfo{
		Addr:  ln.Addr().String(),
		Token: token,
	})
	if err != nil {
		_ = ln.Close()
		return nil, "", nil, fmt.Errorf("marshal control info: %w", err)
	}

	if err := atomicfile.WriteFile(addr, payload, 0o600); err != nil {
		_ = ln.Close()
		return nil, "", nil, fmt.Errorf("write control file: %w", err)
	}

	cleanup := func() {
		raw, err := os.ReadFile(addr)
		if err != nil {
			return
		}
		var cur controlInfo
		if json.Unmarshal(raw, &cur) != nil || cur.Token != token {
			return
		}
		_ = os.Remove(addr)
	}
	return ln, token, cleanup, nil
}

func newControlClient(addr string) (*http.Client, string, string, error) {
	return newControlFileClient(addr)
}
