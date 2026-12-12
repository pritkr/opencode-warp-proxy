package control

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pritkr/opencode-warp-proxy/internal/config"
)

func newTestAddr(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	// macOS Unix domain socket paths are capped at 103 bytes (sun_path).
	if len(filepath.Join(dir, name)) > 95 {
		shortDir, err := os.MkdirTemp("/tmp", "owp-")
		if err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
			dir = shortDir
		}
	}
	return filepath.Join(dir, name)
}

func TestDefaultAddrMatchesConfigControlAddr(t *testing.T) {
	got, err := DefaultAddr()
	if err != nil {
		t.Fatalf("DefaultAddr() error: %v", err)
	}
	if want := config.ControlAddr(); got != want {
		t.Fatalf("DefaultAddr() = %q, want config.ControlAddr() = %q", got, want)
	}
}

func TestControlStatusAndRotateDebounce(t *testing.T) {
	addr := newTestAddr(t, "c.sock")
	var rotations atomic.Int64

	srv, err := NewServer(addr, Config{
		Cooldown: 200 * time.Millisecond,
		OnStatus: func() Status {
			return Status{
				Running:   true,
				ProxyAddr: "127.0.0.1:8118",
				SessionID: "sess-1",
				EgressIP:  "2606:4700::1",
				Rotations: rotations.Load(),
			}
		},
		OnRotate: func(_ context.Context) (RotateResponse, error) {
			n := rotations.Add(1)
			return RotateResponse{
				Rotated:   true,
				SessionID: "sess-" + string(rune('0'+n)),
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	st, err := GetStatus(addr)
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	if !st.Running || st.ProxyAddr != "127.0.0.1:8118" || st.SessionID != "sess-1" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// First rotate should execute.
	r1, err := Rotate(addr)
	if err != nil {
		t.Fatalf("first Rotate failed: %v", err)
	}
	if !r1.Rotated || r1.Debounced {
		t.Fatalf("expected first rotate to succeed without debounce, got %+v", r1)
	}
	if got := rotations.Load(); got != 1 {
		t.Fatalf("expected 1 rotation, got %d", got)
	}

	// Burst rotates inside cooldown should all debounce.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := Rotate(addr)
			if err != nil {
				t.Errorf("debounced Rotate error: %v", err)
				return
			}
			if r.Rotated || !r.Debounced {
				t.Errorf("expected debounced response, got %+v", r)
			}
		}()
	}
	wg.Wait()
	if got := rotations.Load(); got != 1 {
		t.Fatalf("expected rotations to remain 1 during cooldown, got %d", got)
	}

	// Wait past cooldown, then rotate again.
	time.Sleep(250 * time.Millisecond)
	r2, err := Rotate(addr)
	if err != nil {
		t.Fatalf("post-cooldown Rotate failed: %v", err)
	}
	if !r2.Rotated || r2.Debounced {
		t.Fatalf("expected post-cooldown rotate to succeed, got %+v", r2)
	}
	if got := rotations.Load(); got != 2 {
		t.Fatalf("expected 2 rotations after cooldown, got %d", got)
	}
}

func TestControlStop(t *testing.T) {
	addr := newTestAddr(t, "stop.sock")
	stopped := make(chan struct{})
	var stopOnce sync.Once

	srv, err := NewServer(addr, Config{
		OnStop: func() {
			stopOnce.Do(func() { close(stopped) })
		},
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if err := Stop(addr); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnStop callback")
	}

	// Poll briefly for server close cleanup.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := GetStatus(addr); err != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected GetStatus to fail after Stop")
}

func TestControlMethodNotAllowed(t *testing.T) {
	addr := newTestAddr(t, "method.sock")
	srv, err := NewServer(addr, Config{})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	var out RotateResponse
	err = doJSON(http.MethodGet, addr, "/rotate", &out)
	if err == nil {
		t.Fatal("expected error for GET /rotate")
	}
}

func TestControlRotatePanicDoesNotLatchDebounce(t *testing.T) {
	addr := newTestAddr(t, "panic.sock")
	var calls atomic.Int32
	srv, err := NewServer(addr, Config{
		Cooldown: 200 * time.Millisecond,
		OnRotate: func(_ context.Context) (RotateResponse, error) {
			if calls.Add(1) == 1 {
				panic("boom")
			}
			return RotateResponse{Rotated: true, SessionID: "sess-ok"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if _, err := Rotate(addr); err == nil || !strings.Contains(err.Error(), "rotate panic") {
		t.Fatalf("expected rotate panic error, got %v", err)
	}

	// The panic must not latch rotating=true, but it does stamp the
	// cooldown window: an immediate retry debounces, and a retry after
	// the cooldown executes normally.
	r, err := Rotate(addr)
	if err != nil {
		t.Fatalf("retry Rotate failed: %v", err)
	}
	if r.Rotated || !r.Debounced {
		t.Fatalf("expected immediate retry to be debounced after panic, got %+v", r)
	}
	time.Sleep(250 * time.Millisecond) // Cooldown is 200ms in this test.
	r, err = Rotate(addr)
	if err != nil {
		t.Fatalf("post-cooldown Rotate failed: %v", err)
	}
	if !r.Rotated || r.Debounced {
		t.Fatalf("expected post-cooldown rotate to succeed, got %+v", r)
	}
}

func TestControlStopPanicStillCloses(t *testing.T) {
	addr := newTestAddr(t, "stop-panic.sock")
	srv, err := NewServer(addr, Config{
		OnStop: func() { panic("stop boom") },
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if err := Stop(addr); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := GetStatus(addr); err != nil {
			return // server closed despite the panicking OnStop
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("server still reachable after panicking OnStop; Close was skipped")
}

func TestControlDoubleStartRejected(t *testing.T) {
	addr := newTestAddr(t, "double.sock")
	srv, err := NewServer(addr, Config{})
	if err != nil {
		t.Fatalf("first NewServer failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if second, err := NewServer(addr, Config{}); err == nil {
		_ = second.Close()
		t.Fatal("expected second NewServer on same addr to fail")
	}
	// First server must still be answering after the rejected start.
	if _, err := GetStatus(addr); err != nil {
		t.Fatalf("GetStatus after rejected double-start failed: %v", err)
	}
}
