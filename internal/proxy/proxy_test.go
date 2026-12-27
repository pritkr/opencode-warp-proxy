package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakePool struct {
	mu       sync.Mutex
	calls    int
	dialAddr string
	dialErr  error
	lastAddr string
}

func (f *fakePool) Acquire(_ context.Context) (DialFunc, func(), error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.dialErr != nil {
		return nil, nil, f.dialErr
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		f.mu.Lock()
		f.lastAddr = addr
		f.mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "tcp", f.dialAddr)
	}, func() {}, nil
}

func (f *fakePool) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startServer(t *testing.T, pool Pool) (*Server, chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := New(pool, ln.Addr().String())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, errCh
}

func TestBypassTable(t *testing.T) {
	cases := map[string]bool{
		"localhost": true, "LOCALHOST.": true, "foo.localhost": true, "a.b.localhost:443": true,
		"127.0.0.1": true, "127.0.0.1:443": true, "127.5.0.9": true,
		"[::1]:443": true, "::1": true,
		"10.0.0.1": true, "172.16.0.1:80": true, "172.31.255.1": true, "192.168.1.1": true,
		"169.254.1.1": true, "fd00::1": true, "fe80::1": true, "100.100.1.1": true,
		"fe80::1%en0": true, "[fe80::1%en0]:443": true,
		"0.0.0.0": true, "[::]:443": true,
		"example.com": false, "example.com:443": false, "opencode.ai:443": false,
		"8.8.8.8": false, "172.32.0.1": false, "172.15.0.1": false, "100.128.0.1": false,
		"localhost.evil.com": false, "notlocalhost": false,
	}
	for in, want := range cases {
		if got := bypass(in); got != want {
			t.Errorf("bypass(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestConnectViaPool(t *testing.T) {
	echo := startEcho(t)
	pool := &fakePool{dialAddr: echo}
	srv, _ := startServer(t, pool)

	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
	if pool.callCount() != 1 {
		t.Fatalf("pool Acquire calls = %d, want 1", pool.callCount())
	}
}

func TestConnectBypassDirect(t *testing.T) {
	echo := startEcho(t)
	pool := &fakePool{dialErr: fmt.Errorf("pool must not be used")}
	srv, _ := startServer(t, pool)

	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echo, echo); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT status = %d, want 200 (direct bypass)", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
	if n := pool.callCount(); n != 0 {
		t.Fatalf("pool Acquire calls = %d, want 0 for bypass target", n)
	}
}

func TestPlainHTTPViaPool(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "uri=%s host=%s", r.RequestURI, r.Host)
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	pool := &fakePool{dialAddr: backendAddr}
	srv, _ := startServer(t, pool)

	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET http://example.com/hello?x=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "uri=/hello?x=1") {
		t.Fatalf("body = %q, want origin-form uri=/hello?x=1", body)
	}
	pool.mu.Lock()
	last := pool.lastAddr
	pool.mu.Unlock()
	if last != "example.com:80" {
		t.Fatalf("pool dial target = %q, want example.com:80", last)
	}
}

func TestConnectPoolFailure502(t *testing.T) {
	pool := &fakePool{dialErr: fmt.Errorf("no session")}
	srv, _ := startServer(t, pool)

	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
}

func TestShutdownIdleServer(t *testing.T) {
	pool := &fakePool{dialAddr: "127.0.0.1:1"}
	srv, errCh := startServer(t, pool)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after Shutdown")
	}
}

func TestBypassZoneAndUnspecified(t *testing.T) {
	for _, tc := range []struct {
		auth string
		want bool
	}{
		{"[fe80::1%eth0]:443", true},
		{"[::1%lo0]:8080", true},
		{"0.0.0.0:8080", true},
		{"[::]:8080", true},
		{"100.64.0.1:443", true},
		{"api.opencode.ai:443", false},
	} {
		if got := bypass(tc.auth); got != tc.want {
			t.Errorf("bypass(%q) = %v, want %v", tc.auth, got, tc.want)
		}
	}
}

func TestOriginFormPlainRejected400(t *testing.T) {
	pool := &fakePool{dialAddr: "127.0.0.1:1"}
	srv, _ := startServer(t, pool)

	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if n := pool.callCount(); n != 0 {
		t.Fatalf("pool Acquire calls = %d, want 0 for origin-form request", n)
	}
}

func TestPlainHTTPOriginForm400(t *testing.T) {
	pool := &fakePool{dialAddr: "127.0.0.1:1"}
	srv, _ := startServer(t, pool)
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: 127.0.0.1:8118\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

type failoverFakePool struct {
	mu       sync.Mutex
	failed   bool
	failover int
	goodAddr string
}

func (f *failoverFakePool) Acquire(ctx context.Context) (DialFunc, func(), error) {
	return f.AcquireFor(ctx, "")
}

func (f *failoverFakePool) AcquireFor(ctx context.Context, key string) (DialFunc, func(), error) {
	f.mu.Lock()
	shouldFail := !f.failed
	f.mu.Unlock()
	if shouldFail {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, fmt.Errorf("stalled upstream")
		}, func() {}, nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, f.goodAddr)
	}, func() {}, nil
}

func (f *failoverFakePool) FailoverKey(ctx context.Context, key string) {
	f.mu.Lock()
	f.failed = true
	f.failover++
	f.mu.Unlock()
}

func TestConnectFailoverRetry(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.Copy(c, c)
	}()

	pool := &failoverFakePool{goodAddr: echoLn.Addr().String()}
	srv, _ := startServer(t, pool)
	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic dXNlcjpw\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 after failover", resp.StatusCode)
	}
	pool.mu.Lock()
	fc := pool.failover
	pool.mu.Unlock()
	if fc != 1 {
		t.Fatalf("failover count = %d, want 1", fc)
	}
}

type hungPool struct {
	unblock chan struct{}
}

func (h hungPool) Acquire(context.Context) (DialFunc, func(), error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-h.unblock // deliberately ignores ctx
		return nil, fmt.Errorf("hung")
	}, func() {}, nil
}

func TestDialTargetForReturnsPromptlyOnHungDialer(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)

	srv := New(hungPool{unblock: unblock}, "127.0.0.1:0")
	srv.dialTimeout = 50 * time.Millisecond

	start := time.Now()
	_, _, err := srv.dialTargetFor(context.Background(), "example.com:443", "")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("dialTargetFor blocked %v on hung dialer", elapsed)
	}
}

func TestShouldWarpTargetWithAllowlist(t *testing.T) {
	t.Setenv("OPENCODE_WARP_HOSTS", " .opencode.ai, *.anthropic.com , , api.openai.com. ")
	srv := New(&fakePool{}, "127.0.0.1:0")

	cases := []struct {
		target string
		want   bool
	}{
		{"opencode.ai:443", true},
		{"zen.opencode.ai:443", true},
		{"evilopencode.ai:443", false},
		{"api.anthropic.com:443", true},
		{"anthropic.com:443", true},
		{"api.openai.com.:443", true},
		{"example.com:443", false},
		{"127.0.0.1:443", false},
	}
	for _, tc := range cases {
		if got := srv.shouldWarpTarget(tc.target); got != tc.want {
			t.Fatalf("shouldWarpTarget(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}

	t.Setenv("OPENCODE_WARP_HOSTS", "")
	srvAll := New(&fakePool{}, "127.0.0.1:0")
	if !srvAll.shouldWarpTarget("example.com:443") {
		t.Fatal("empty OPENCODE_WARP_HOSTS should warp all non-bypass targets")
	}

	t.Setenv("OPENCODE_WARP_HOSTS", "*")
	srvStar := New(&fakePool{}, "127.0.0.1:0")
	if !srvStar.shouldWarpTarget("api.anthropic.com:443") {
		t.Fatal("OPENCODE_WARP_HOSTS=* should warp all non-bypass targets")
	}
}

func TestDialTargetForEnforcesWarpHostsOnKeyedRequest(t *testing.T) {
	t.Setenv("OPENCODE_WARP_HOSTS", "opencode.ai")
	fp := &fakePool{dialAddr: "127.0.0.1:1"}
	srv := New(fp, "127.0.0.1:0")
	srv.dialTimeout = 200 * time.Millisecond

	// Non-allowlisted host with a session key must NOT invoke the WARP pool.
	_, _, _ = srv.dialTargetFor(context.Background(), "not-allowed.invalid:443", "ses_keyed")
	if got := fp.callCount(); got != 0 {
		t.Fatalf("pool called %d times for non-allowlisted keyed host, want 0", got)
	}
}

func TestDialTargetForBypassesDirectModelProvidersByDefault(t *testing.T) {
	t.Setenv("OPENCODE_WARP_HOSTS", "")
	t.Setenv("OPENCODE_WARP_BYPASS_HOSTS", "custom-direct.example")
	fp := &fakePool{dialAddr: "127.0.0.1:1"}
	srv := New(fp, "127.0.0.1:0")
	srv.dialTimeout = 200 * time.Millisecond

	directHosts := []string{
		"generativelanguage.googleapis.com:443",
		"aiplatform.googleapis.com:443",
		"cloudcode-pa.googleapis.com:443",
		"api.openai.com:443",
		"chatgpt.com:443",
		"api.anthropic.com:443",
		"claude.ai:443",
		"api.mistral.ai:443",
		"api.groq.com:443",
		"openrouter.ai:443",
		"custom-direct.example:443",
		"sub.custom-direct.example:443",
	}
	for _, target := range directHosts {
		if !srv.shouldBypassTarget(target) {
			t.Fatalf("shouldBypassTarget(%q) = false, want true", target)
		}
		_, _, _ = srv.dialTargetFor(context.Background(), target, "ses_keyed")
	}
	if got := fp.callCount(); got != 0 {
		t.Fatalf("pool called %d times for bypassed model hosts, want 0", got)
	}

	if srv.shouldBypassTarget("opencode.ai:443") || srv.shouldBypassTarget("zen.opencode.ai:443") {
		t.Fatal("opencode.ai must not be bypassed by default")
	}
	if srv.shouldBypassTarget("api.deepseek.com:443") {
		t.Fatal("api.deepseek.com must not be bypassed by default")
	}

	// Explicit OPENCODE_WARP_BYPASS_HOSTS still overrides OPENCODE_WARP_HOSTS.
	t.Setenv("OPENCODE_WARP_HOSTS", "opencode.ai,api.openai.com,custom-direct.example")
	srvAllow := New(fp, "127.0.0.1:0")
	if srvAllow.shouldBypassTarget("api.openai.com:443") {
		t.Fatal("explicit OPENCODE_WARP_HOSTS should allow opting in api.openai.com")
	}
	if !srvAllow.shouldBypassTarget("custom-direct.example:443") {
		t.Fatal("OPENCODE_WARP_BYPASS_HOSTS must override OPENCODE_WARP_HOSTS")
	}
}
