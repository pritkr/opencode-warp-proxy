package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Each synthetic upstream prefixes both chunks with its assigned session key.
// Any accidental mixing of streams or credentials fails the response check.
type streamingPool struct {
	active   atomic.Int32
	released atomic.Int32
}

func (*streamingPool) Acquire(context.Context) (DialFunc, func(), error) {
	return nil, nil, fmt.Errorf("missing session binding")
}

func (p *streamingPool) AcquireFor(_ context.Context, key string) (DialFunc, func(), error) {
	p.active.Add(1)
	return func(context.Context, string, string) (net.Conn, error) {
		up, origin := net.Pipe()
		go func() {
			defer origin.Close()
			sc := bufio.NewScanner(origin)
			for sc.Scan() {
				if _, err := fmt.Fprintf(origin, "data: %s/%s\n", key, sc.Text()); err != nil {
					return
				}
				if _, err := fmt.Fprintf(origin, "data: %s/done\n\n", key); err != nil {
					return
				}
			}
		}()
		return up, nil
	}, func() { p.active.Add(-1); p.released.Add(1) }, nil
}

func TestParallelPersistentConnectStreams(t *testing.T) {
	const sessions = 100
	turns := 100
	if testing.Short() {
		turns = 3
	}
	p := new(streamingPool)
	srv, _ := startServer(t, p)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var ready, workers sync.WaitGroup
	start := make(chan struct{})
	for i := range sessions {
		ready.Add(1)
		workers.Go(func() {
			connected := false
			defer func() {
				if !connected {
					ready.Done()
				}
			}()
			key := fmt.Sprintf("ses-%d", i)
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", srv.Addr())
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(deadline)
			auth := base64.StdEncoding.EncodeToString([]byte(key + ":x"))
			if _, err := fmt.Fprintf(conn, "CONNECT fixture.invalid:443 HTTP/1.1\r\nHost: fixture.invalid:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth); err != nil {
				t.Error(err)
				return
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
			if err != nil || resp.StatusCode != 200 {
				t.Errorf("%s: response %v, err %v", key, resp, err)
				return
			}
			connected = true
			ready.Done()
			<-start
			var buf [128]byte
			for turn := range turns {
				if _, err := fmt.Fprintf(conn, "%d\n", turn); err != nil {
					t.Error(err)
					return
				}
				want := fmt.Sprintf("data: %s/%d\ndata: %s/done\n\n", key, turn, key)
				got := buf[:len(want)]
				if _, err := io.ReadFull(reader, got); err != nil || string(got) != want {
					t.Errorf("%s turn %d: got %q, err %v", key, turn, got, err)
					return
				}
			}
		})
	}
	ready.Wait()
	if n := p.active.Load(); n != sessions {
		t.Errorf("only %d simultaneous streams", n)
	}
	close(start)
	workers.Wait()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if active, released := p.active.Load(), p.released.Load(); active != 0 || released != sessions {
		t.Fatalf("active=%d released=%d", active, released)
	}
}
