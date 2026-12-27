package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

func TestControlRotateAcceptsEmptyKeyAndSeparatesFailoverBucket(t *testing.T) {
	addr := newTestAddr(t, "buckets.sock")
	var rotateCalls, failoverCalls atomic.Int32
	srv, err := NewServer(addr, Config{
		Cooldown: 500 * time.Millisecond,
		OnRotateKey: func(_ context.Context, key string) (RotateResponse, error) {
			rotateCalls.Add(1)
			return RotateResponse{Rotated: true, SessionID: "1"}, nil
		},
		OnFailover: func(_ context.Context, key string) (RotateResponse, error) {
			failoverCalls.Add(1)
			return RotateResponse{Rotated: true, SessionID: "2"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	c, baseURL, token, err := newControlClient(addr)
	if err != nil {
		t.Fatalf("newControlClient failed: %v", err)
	}
	postControl := func(path, body string) (int, RotateResponse) {
		req, err := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest(%s) failed: %v", path, err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("POST %s failed: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out RotateResponse
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
				t.Fatalf("decode %s failed: %v", path, err)
			}
		}
		return resp.StatusCode, out
	}

	// 1. POST /rotate with {"key":""} must succeed (200), not 400.
	code, out := postControl("/rotate", `{"key":""}`)
	if code != http.StatusOK || !out.Rotated {
		t.Fatalf("POST /rotate {\"key\":\"\"} = (%d, %+v), want (200, Rotated=true)", code, out)
	}
	if rotateCalls.Load() != 1 {
		t.Fatalf("rotateCalls = %d, want 1", rotateCalls.Load())
	}

	// 2. /failover followed immediately by /rotate on the same key must NOT debounce.
	fCode, fOut := postControl("/failover", `{"key":"ses_split"}`)
	if fCode != http.StatusOK || !fOut.Rotated || fOut.Debounced {
		t.Fatalf("POST /failover = (%d, %+v), want (200, Rotated=true, Debounced=false)", fCode, fOut)
	}
	rCode, rOut := postControl("/rotate", `{"key":"ses_split"}`)
	if rCode != http.StatusOK || !rOut.Rotated || rOut.Debounced {
		t.Fatalf("POST /rotate after /failover = (%d, %+v), want (200, Rotated=true, Debounced=false)", rCode, rOut)
	}
	if failoverCalls.Load() != 1 || rotateCalls.Load() != 2 {
		t.Fatalf("calls failover=%d rotate=%d, want 1/2", failoverCalls.Load(), rotateCalls.Load())
	}
}

func TestControlRotateCoalescesInflightAndFlagsFailedCooldown(t *testing.T) {
	addr := newTestAddr(t, "coalesce.sock")
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	srv, err := NewServer(addr, Config{
		Cooldown: 200 * time.Millisecond,
		OnRotate: func(_ context.Context) (RotateResponse, error) {
			n := calls.Add(1)
			if n == 1 {
				close(started)
				<-release
				return RotateResponse{Rotated: true, SessionID: "s-new"}, nil
			}
			return RotateResponse{}, errors.New("upstream exhausted")
		},
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	var wg sync.WaitGroup
	var r1, r2 RotateResponse
	var e1, e2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		r1, e1 = Rotate(addr)
	}()
	<-started
	go func() {
		defer wg.Done()
		r2, e2 = Rotate(addr)
	}()
	time.Sleep(40 * time.Millisecond)
	close(release)
	wg.Wait()

	if e1 != nil || e2 != nil {
		t.Fatalf("errors e1=%v e2=%v", e1, e2)
	}
	if !r1.Rotated || r1.SessionID != "s-new" {
		t.Fatalf("r1 = %+v, want Rotated=true SessionID=s-new", r1)
	}
	if r2.Rotated || !r2.Debounced || r2.SessionID != "s-new" {
		t.Fatalf("r2 = %+v, want coalesced Debounced=true SessionID=s-new", r2)
	}

	// Wait for cooldown to expire, then fail and verify Failed=true during cooldown.
	time.Sleep(250 * time.Millisecond)
	if _, err := Rotate(addr); err == nil {
		t.Fatalf("expected error on 2nd rotate")
	}
	rFailCool, err := Rotate(addr)
	if err != nil {
		t.Fatalf("cooldown call after failure returned error: %v", err)
	}
	if !rFailCool.Debounced || !rFailCool.Failed {
		t.Fatalf("rFailCool = %+v, want Debounced=true Failed=true", rFailCool)
	}
}

func TestForceRotateBypassesCooldownAndEmptyFailoverKeyAllowed(t *testing.T) {
	addr := newTestAddr(t, "force.sock")
	var rotCalls, failCalls atomic.Int32
	srv, err := NewServer(addr, Config{
		Cooldown: 5 * time.Second,
		OnRotateKey: func(_ context.Context, key string) (RotateResponse, error) {
			n := rotCalls.Add(1)
			return RotateResponse{Rotated: true, SessionID: fmt.Sprintf("r%d", n)}, nil
		},
		OnFailover: func(_ context.Context, key string) (RotateResponse, error) {
			n := failCalls.Add(1)
			return RotateResponse{Rotated: true, SessionID: fmt.Sprintf("f%d", n)}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	postRaw := func(path, body string) (int, RotateResponse) {
		client, baseURL, token, err := newControlClient(addr)
		if err != nil {
			t.Fatalf("newControlClient: %v", err)
		}
		req, _ := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		var out RotateResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	if code, out := postRaw("/rotate", `{"key":"ses1"}`); code != 200 || !out.Rotated {
		t.Fatalf("first rotate = (%d, %+v)", code, out)
	}
	if code, out := postRaw("/rotate", `{"key":"ses1"}`); code != 200 || !out.Debounced {
		t.Fatalf("normal second rotate within cooldown = (%d, %+v), want debounced", code, out)
	}
	if code, out := postRaw("/rotate", `{"key":"ses1","force":true}`); code != 200 || !out.Rotated {
		t.Fatalf("forced second rotate within cooldown = (%d, %+v), want rotated", code, out)
	}
	if code, out := postRaw("/failover", `{"key":""}`); code != 200 || !out.Rotated {
		t.Fatalf("unkeyed failover = (%d, %+v), want 200 rotated", code, out)
	}
	if rotCalls.Load() != 2 || failCalls.Load() != 1 {
		t.Fatalf("calls rot=%d fail=%d, want 2/1", rotCalls.Load(), failCalls.Load())
	}
}

func TestControlResetEndpoint(t *testing.T) {
	addr := newTestAddr(t, "reset.sock")
	var rotCalls, resetCalls atomic.Int32
	srv, err := NewServer(addr, Config{
		Cooldown: time.Minute,
		OnRotateKey: func(_ context.Context, _ string) (RotateResponse, error) {
			rotCalls.Add(1)
			return RotateResponse{Rotated: true, SessionID: "1"}, nil
		},
		OnReset: func(_ context.Context) (RotateResponse, error) {
			resetCalls.Add(1)
			return RotateResponse{Rotated: true, SessionID: "2", Message: "id=2 ep=162.159.198.2:443"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if resp, err := Rotate(addr); err != nil || !resp.Rotated {
		t.Fatalf("Rotate = (%+v, %v)", resp, err)
	}
	// Reset must invoke OnReset and clear cooldown state so immediate Rotate succeeds.
	if resp, err := Reset(addr); err != nil || !resp.Rotated || resp.SessionID != "2" {
		t.Fatalf("Reset = (%+v, %v), want rotated id=2", resp, err)
	}
	if resp, err := Rotate(addr); err != nil || !resp.Rotated || resp.Debounced {
		t.Fatalf("Rotate immediately after Reset = (%+v, %v), want rotated (cooldown cleared)", resp, err)
	}
	if resetCalls.Load() != 1 || rotCalls.Load() != 2 {
		t.Fatalf("calls reset=%d rot=%d, want 1/2", resetCalls.Load(), rotCalls.Load())
	}
}
