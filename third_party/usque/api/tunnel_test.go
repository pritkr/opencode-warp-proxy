package api

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type blockingDevice struct {
	reads atomic.Int32
	done  chan struct{}
}

func (d *blockingDevice) ReadPacket([]byte) (int, error) {
	d.reads.Add(1)
	<-d.done
	return 0, net.ErrClosed
}
func (*blockingDevice) WritePacket([]byte) error { return nil }

func TestMaintainTunnelSingleDeviceReaderAcrossReconnects(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dev := &blockingDevice{done: make(chan struct{})}
	ready, down := 0, 0
	MaintainTunnel(ctx, MaintainTunnelConfig{
		TLSConfig: &tls.Config{InsecureSkipVerify: true}, // isolated loopback fixture
		Endpoint:  server.Listener.Addr(), UseHTTP2: true, AlwaysReconnect: true, MTU: 1280,
		DialContext: (&net.Dialer{}).DialContext,
		Device:      dev, CloseDevice: func() { close(dev.done) },
		EstablishTimeout: time.Second, ReconnectDelay: time.Millisecond,
		OnReady: func() { ready++ },
		OnUnavailable: func() {
			down++
			if down == 5 {
				cancel()
			}
		},
	})
	if ready != 5 || down != 5 || dev.reads.Load() != 1 {
		t.Fatalf("ready=%d down=%d reads=%d", ready, down, dev.reads.Load())
	}
}

func TestTunnelWatchdogDisarms(t *testing.T) {
	ctx, stop, disarm := attemptContext(t.Context(), 50*time.Millisecond)
	defer stop()
	if !disarm() {
		t.Fatal("premature timeout")
	}
	select {
	case <-ctx.Done():
		t.Fatal("disarmed timer closed a healthy tunnel")
	case <-time.After(75 * time.Millisecond):
	}
}

func TestTunnelWatchdogCancelsStalledTLS(t *testing.T) {
	dev := &blockingDevice{done: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var attempts atomic.Int32
	MaintainTunnel(ctx, MaintainTunnelConfig{
		TLSConfig: &tls.Config{ServerName: "localhost"},
		Endpoint:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, UseHTTP2: true, AlwaysReconnect: true, MTU: 1280,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if attempts.Add(1) == 2 {
				cancel()
				return nil, context.Canceled
			}
			a, b := net.Pipe()
			t.Cleanup(func() { _ = b.Close() })
			return a, nil
		},
		Device: dev, CloseDevice: func() { close(dev.done) },
		EstablishTimeout: 20 * time.Millisecond, ReconnectDelay: time.Millisecond,
		OnReady: func() { t.Fatal("TLS stall reported ready") },
	})
	if attempts.Load() != 2 {
		t.Fatalf("attempts %d, expected a reconnect", attempts.Load())
	}
}
