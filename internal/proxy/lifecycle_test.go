package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

type recoveryOwner struct{ *failoverFakePool }

func (recoveryOwner) HandlesDialRecovery() bool { return true }

func TestPoolOwnedDialRecovery(t *testing.T) {
	p := recoveryOwner{&failoverFakePool{}}
	s := New(p, "")
	if _, _, err := s.dialTarget(context.Background(), "example.com:443"); err == nil || p.failover != 0 {
		t.Fatalf("dial error %v, duplicate failovers %d", err, p.failover)
	}
}

type latePool struct {
	unblock, released chan struct{}
	conn              net.Conn
}

func (p latePool) Acquire(context.Context) (DialFunc, func(), error) {
	return func(context.Context, string, string) (net.Conn, error) { <-p.unblock; return p.conn, nil }, func() { close(p.released) }, nil
}

func TestLateDialReleasesAndBoundsWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, peer := net.Pipe()
		defer peer.Close()
		p := latePool{make(chan struct{}), make(chan struct{}), c}
		s := New(p, "")
		s.dialSlots = make(chan struct{}, 1)
		for range 2 {
			started := time.Now()
			_, _, err := s.dialTarget(context.Background(), "example.com:443")
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != defaultDialTimeout {
				t.Fatalf("unexpected dial %v after %v", err, time.Since(started))
			}
		}
		if n := len(s.dialSlots); n != 1 {
			t.Fatalf("%d workers", n)
		}
		if err := s.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
		if s.trackUp(c) {
			t.Fatal("late registration accepted")
		}
		close(p.unblock)
		synctest.Wait()
		select {
		case <-p.released:
		default:
			t.Fatal("late lease retained")
		}
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("late dial: %v", err)
		}
	})
}

type halfConn struct{ net.Conn }

func (halfConn) CloseWrite() error { return nil }

type clientEOF struct{ halfConn }

func (clientEOF) Read([]byte) (int, error) { return 0, io.EOF }

func TestRelayClientEOFPreservesSlowResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		up, origin := net.Pipe()
		defer client.Close()
		defer peer.Close()
		defer up.Close()
		defer origin.Close()
		go relay(clientEOF{halfConn{client}}, halfConn{up})
		go func() {
			time.Sleep(5 * upstreamDrainGrace)
			_, _ = io.WriteString(origin, "done")
			_ = origin.Close()
		}()
		var buf [4]byte
		if _, err := io.ReadFull(peer, buf[:]); err != nil || string(buf[:]) != "done" {
			t.Fatalf("response %q, err %v", buf, err)
		}
	})
}

func TestRelayReleasesSilentClient(t *testing.T) {
	for _, reset := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			client, peer := net.Pipe()
			up, origin := net.Pipe()
			defer client.Close()
			defer peer.Close()
			defer up.Close()
			defer origin.Close()
			if reset {
				_ = up.Close()
			} else {
				_ = origin.Close()
			}
			start := time.Now()
			relay(halfConn{client}, halfConn{up})
			elapsed := time.Since(start)
			if elapsed > upstreamDrainGrace || (reset && elapsed != 0) {
				t.Fatalf("reset=%v took %v", reset, elapsed)
			}
		})
	}
}
